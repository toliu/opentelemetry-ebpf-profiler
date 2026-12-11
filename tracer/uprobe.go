package tracer

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	log "github.com/sirupsen/logrus"
	"github.com/toliu/opentelemetry-ebpf-profiler/libpf"
	"github.com/toliu/opentelemetry-ebpf-profiler/process"
	"github.com/toliu/opentelemetry-ebpf-profiler/processmanager"
	"github.com/toliu/opentelemetry-ebpf-profiler/reporter"
	"github.com/toliu/opentelemetry-ebpf-profiler/reporter/hotspotmem"
	"github.com/toliu/opentelemetry-ebpf-profiler/util"
	"golang.org/x/exp/maps"
)

// #include "../support/ebpf/types.h"
import "C"

const (
	goVersionPrefix = "Go cmd/compile"
)

var ErrVersionNotFound = errors.New("version info not found")

type uprobe struct {
	exec                *link.Executable
	symbol              string
	progEnter, progExit string
	canFail             bool
}

const maxMemProfileRetries = 5

// memProfileEntry tracks per-PID memory profiling hook state and retry count.
type memProfileEntry struct {
	odfi      util.OnDiskFileIdentifier // 该 pid 所共享的文件级 uprobe；零值表示 hotspot 或无文件
	hotspot   bool                      // 是否使用 per-pid hotspot profiling
	failCount int
	hooked    bool // true if hooks were successfully attached at least once
}

// memFileEntry 表示按文件（inode）挂载的一整套 uprobe，被多个 pid 共享。
// refs 记录当前引用该文件的 pid 数量，归零时 detach。
type memFileEntry struct {
	lang  libpf.InterpreterType
	links []*link.Link
	refs  int
}

// loadUProbeUnwinders reuses large parts of loadPerfUnwinders. By default all eBPF programs
// are written as perf event eBPF programs. loadUProbeUnwinders dynamically rewrites the
// specification of these programs to kprobe eBPF programs and adjusts tail call maps.
func loadUProbeUnwinders(coll *cebpf.CollectionSpec, ebpfProgs map[string]*cebpf.Program,
	tailcallMap *cebpf.Map, progs []progLoaderHelper,
	bpfVerifierLogLevel uint32, perfTailCallMapFD int) error {
	programOptions := cebpf.ProgramOptions{
		LogLevel: cebpf.LogLevel(bpfVerifierLogLevel),
	}
	for _, unwindProg := range progs {
		if !unwindProg.enable {
			continue
		}

		unwindProgName := unwindProg.name
		if !unwindProg.noTailCallTarget {
			unwindProgName = "kprobe_" + unwindProg.name
		}

		progSpec, ok := coll.Programs[unwindProgName]
		if !ok {
			return fmt.Errorf("program %s does not exist", unwindProgName)
		}

		// Replace the prog array for the tail calls.
		insns := progArrayReferences(perfTailCallMapFD, progSpec.Instructions)
		for _, ins := range insns {
			if err := progSpec.Instructions[ins].AssociateMap(tailcallMap); err != nil {
				return fmt.Errorf("failed to rewrite map ptr: %v", err)
			}
		}

		// uprobe ebpf程序不需要绑定内核结构体或方法，此处强制把此字段置为空
		// 后续需要注意：uprobe的ebpf程序将默认有section为'uprobe/'和'uretprobe/'的约定
		if strings.HasPrefix(progSpec.SectionName, "uprobe/") ||
			strings.HasPrefix(progSpec.SectionName, "uretprobe/") {
			progSpec.AttachTo = ""
		}

		if err := loadProgram(ebpfProgs, tailcallMap, unwindProg.progID, progSpec,
			programOptions, unwindProg.noTailCallTarget); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tracer) AttachUProbes(u *uprobe) ([]*link.Link, error) {
	var resLinks []*link.Link
	if enter, ok := t.ebpfProgs[u.progEnter]; ok {
		if uprobeLink, err := u.exec.Uprobe(u.symbol, enter, nil); err != nil {
			if u.canFail {
				return nil, nil
			}
			return nil, fmt.Errorf("failed to attach u-probe program %s: %v", u.progEnter, err)
		} else {
			resLinks = append(resLinks, &uprobeLink)
		}
	}
	if exit, ok := t.ebpfProgs[u.progExit]; ok {
		if uRetProbeLink, err := u.exec.Uretprobe(u.symbol, exit, nil); err != nil {
			if u.canFail {
				return nil, nil
			}
			return nil, fmt.Errorf("failed to attach u-probe program %s: %v", u.progExit, err)
		} else {
			resLinks = append(resLinks, &uRetProbeLink)
		}
	}
	log.Tracef("attached u-probe program %v", u)
	return resLinks, nil
}

func (t *Tracer) detachMemProfile(pids ...libpf.PID) {
	for _, pid := range pids {
		mh := t.memProfileHooks.WLock()
		entry, ok := (*mh)[pid]
		if ok {
			delete(*mh, pid)
		}
		t.memProfileHooks.WUnlock(&mh)
		if !ok {
			continue
		}

		if entry.hotspot {
			if r, ok := t.reporter.(reporter.HotspotMemReporter); ok {
				r.StopHotspotMemProfiling(int(pid))
			}
		} else {
			t.releaseFile(entry.odfi)
		}
		t.delMemPid(pid)
		log.Tracef("detachMemProfile for pid %v", pid)
	}
}

// StartCLikeMemProfiling starts mem profiling for c/c++/rust by attaching the programs to the hooks.
// uprobe 按文件（inode）全局挂载，不指定 pid，实际过滤由内核侧 mem_target_pids map 完成。
func (t *Tracer) StartCLikeMemProfiling(exec *link.Executable) ([]*link.Link, error) {
	var errs []error
	var links []*link.Link
	for _, u := range []*uprobe{
		{exec, "malloc", "malloc_enter", "malloc_exit", false},
		{exec, "calloc", "calloc_enter", "calloc_exit", false},
		{exec, "realloc", "realloc_enter", "realloc_exit", false},
		{exec, "mmap", "mmap_enter", "mmap_exit", true},
		{exec, "posix_memalign", "posix_memalign_enter", "posix_memalign_exit", false},
		{exec, "valloc", "valloc_enter", "valloc_exit", true},
		{exec, "memalign", "memalign_enter", "memalign_exit", false},
		/* pvalloc在arm64上不存在,不需要挂载 */
		{exec, "pvalloc", "pvalloc_enter", "pvalloc_exit", true},
		{exec, "aligned_alloc", "aligned_alloc_enter", "aligned_alloc_exit", true},
		{exec, "free", "free_enter", "", false},
		{exec, "munmap", "munmap_enter", "", true},
	} {
		if ls, err := t.AttachUProbes(u); err != nil {
			log.Debugf("failed to attach uprobe:%v, err:%v", u, err)
			errs = append(errs, err)
		} else {
			log.Infof("c-like mem profiling attach uprobe on func(%s)", u.symbol)
			links = append(links, ls...)
		}
	}
	return links, errors.Join(errs...)
}

// StartGolangMemProfiling starts mem profiling for golang by attaching the programs to the hooks.
func (t *Tracer) StartGolangMemProfiling(exec *link.Executable, info *processmanager.MemProfileMeta) ([]*link.Link, error) {
	prog := "mallocgc_register_enter"
	if (runtime.GOARCH == "amd64" && info.MinorVersion < 17) ||
		(runtime.GOARCH == "arm64" && info.MinorVersion < 18) {
		prog = "mallocgc_stack_enter"
	}
	u := &uprobe{exec, "runtime.mallocgc", prog, "", false}
	links, err := t.AttachUProbes(u)
	if err != nil {
		log.Debugf("failed to attach uprobe:%v, err:%v", u, err)
	} else {
		log.Infof("golang mem profiling attach uprobe on func(%s) on prog(%s)", u.symbol, prog)
	}
	return links, err
}

// StartPythonMemProfiling starts mem profiling for python by attaching the programs to the hooks.
func (t *Tracer) StartPythonMemProfiling(exec *link.Executable) ([]*link.Link, error) {
	var errs []error
	var links []*link.Link
	for _, u := range []*uprobe{
		{exec, "PyObject_Malloc", "PyObject_Malloc_enter", "PyObject_Malloc_exit", false},
		{exec, "PyObject_Calloc", "PyObject_Calloc_enter", "PyObject_Calloc_exit", false},
		{exec, "PyObject_Realloc", "PyObject_Realloc_enter", "PyObject_Realloc_exit", false},
		{exec, "PyObject_Free", "PyObject_Free_enter", "", false},
	} {
		if ls, err := t.AttachUProbes(u); err != nil {
			log.Debugf("failed to attach uprobe:%v, err:%v", u, err)
			errs = append(errs, err)
		} else {
			log.Infof("python mem profiling attach uprobe on func(%s)", u.symbol)
			links = append(links, ls...)
		}
	}
	return links, errors.Join(errs...)
}

func (t *Tracer) hasMemProfileHooks(pid libpf.PID) bool {
	mh := t.memProfileHooks.RLock()
	entry := (*mh)[pid]
	t.memProfileHooks.RUnlock(&mh)
	if entry == nil {
		return false
	}
	// Hook was successfully attached, or we've given up after max retries.
	return entry.hooked || entry.failCount >= maxMemProfileRetries
}

// hasFailedMemProfile 判断该 pid 是否已失败过但尚未放弃重试。
// 这类 pid 的重试由 ticker 的固定节奏驱动，channel 手动触发时跳过，
// 避免高频 PID 事件瞬间耗尽重试次数。
func (t *Tracer) hasFailedMemProfile(pid libpf.PID) bool {
	mh := t.memProfileHooks.RLock()
	entry := (*mh)[pid]
	t.memProfileHooks.RUnlock(&mh)
	return entry != nil && !entry.hooked && entry.failCount < maxMemProfileRetries
}

func (t *Tracer) updateMemProfileHooks(pid libpf.PID, odfi util.OnDiskFileIdentifier, hotspot bool) {
	mh := t.memProfileHooks.WLock()
	(*mh)[pid] = &memProfileEntry{odfi: odfi, hotspot: hotspot, hooked: true}
	t.memProfileHooks.WUnlock(&mh)
}

func (t *Tracer) triggerMemProfile(p process.Process) error {
	pid := p.PID()
	if t.hasMemProfileHooks(pid) {
		return nil
	}
	memProfileInfo := t.processManager.GetMemProfileInfo(pid)
	if memProfileInfo == nil {
		return fmt.Errorf("unable to start memprofile with pid: %d, can not find MemProfile MetaInfo", pid)
	}

	if t.profilingFilter != nil && !t.profilingFilter.ShouldProfileMem(pid, memProfileInfo.Lang) {
		return nil
	}

	switch memProfileInfo.Lang {
	case libpf.HotSpot:
		cfg := &hotspotmem.OTLPProfilerConfig{
			PID:           int(pid),
			AllocInterval: t.memProfileBlock.Load(), //bytes
		}
		if err := t.startHotspotMemProfiling(memProfileInfo, cfg); err != nil {
			return err
		}
		t.updateMemProfileHooks(pid, util.OnDiskFileIdentifier{}, true)
		return nil
	case libpf.PHP, libpf.PHPJIT, libpf.Kernel, libpf.Ruby, libpf.Perl, libpf.V8, libpf.Dotnet:
		return nil
	}

	var execPath string
	switch memProfileInfo.Lang {
	case libpf.Python:
		execPath = memProfileInfo.LibPythonPath
	case libpf.Golang:
		execPath = memProfileInfo.ExecAbsPath
		if memProfileInfo.MajorVersion == 0 {
			newMemProfileInfo := *memProfileInfo
			// golang在没有栈回溯的时候，也不包含版本信息，需要先解析出go的版本信息
			bi, e := buildinfo.ReadFile(execPath)
			if e != nil {
				return fmt.Errorf("[mem profile] failed to read buildinfo for %s pid(%d): %v", execPath, pid, e)
			}
			major, minor, err := parseGoVersion(bi.GoVersion)
			if err != nil {
				return err
			}
			newMemProfileInfo.MajorVersion = major
			newMemProfileInfo.MinorVersion = minor
			memProfileInfo = &newMemProfileInfo
		}
	default:
		execPath = memProfileInfo.LibcPath
	}
	if execPath == "" {
		return fmt.Errorf("unable to start memprofiling for process %d with empty executeable path: %v", pid, memProfileInfo)
	}
	if err := t.attachFileUprobes(pid, memProfileInfo, execPath); err != nil {
		return err
	}
	return nil
}

// attachFileUprobes 把 pid 挂到其语言对应的文件级 uprobe 上。若该文件已挂载则仅
// 增加引用计数并复用；否则创建（全局 uprobe，不指定 pid）。内核侧 mem_target_pids
// map 决定当前进程是否被采样，因此在挂载前先写入该 pid。
func (t *Tracer) attachFileUprobes(pid libpf.PID, info *processmanager.MemProfileMeta, execPath string) error {
	odfi, err := fileIdent(execPath)
	if err != nil {
		return err
	}
	// 先写内核过滤 map：map 满时在此失败，从而不留 refs/probed 的悬空引用；
	// 后续任何失败都会回滚该条目，保证 mem_target_pids 与实际挂载一致。
	if err := t.putMemPid(pid); err != nil {
		return err
	}

	fh := t.memFileHooks.WLock()
	if entry, ok := (*fh)[odfi]; ok {
		if entry.lang != info.Lang {
			t.memFileHooks.WUnlock(&fh)
			t.delMemPid(pid)
			return fmt.Errorf("inode %d:%d already profiled as %s, not %s",
				odfi.DeviceID, odfi.InodeNum, entry.lang, info.Lang)
		}
		entry.refs++
		t.memFileHooks.WUnlock(&fh)
		t.updateMemProfileHooks(pid, odfi, false)
		return nil
	}
	t.memFileHooks.WUnlock(&fh)

	exec, err := link.OpenExecutable(execPath)
	if err != nil {
		t.delMemPid(pid)
		return err
	}

	var links []*link.Link
	switch info.Lang {
	case libpf.Golang:
		links, err = t.StartGolangMemProfiling(exec, info)
	case libpf.Python:
		links, err = t.StartPythonMemProfiling(exec)
	default:
		links, err = t.StartCLikeMemProfiling(exec)
	}
	if err != nil {
		t.delMemPid(pid)
		return err
	}

	fh = t.memFileHooks.WLock()
	(*fh)[odfi] = &memFileEntry{lang: info.Lang, links: links, refs: 1}
	t.memFileHooks.WUnlock(&fh)

	t.updateMemProfileHooks(pid, odfi, false)
	return nil
}

// releaseFile 递减文件引用计数，归零时 detach 整个文件的 uprobe。
func (t *Tracer) releaseFile(odfi util.OnDiskFileIdentifier) {
	fh := t.memFileHooks.WLock()
	entry, ok := (*fh)[odfi]
	if !ok {
		t.memFileHooks.WUnlock(&fh)
		return
	}
	entry.refs--
	if entry.refs <= 0 {
		delete(*fh, odfi)
		t.memFileHooks.WUnlock(&fh)
		for _, _link := range entry.links {
			if e := (*_link).Close(); e != nil {
				log.Debugf("failed to close memprofile link: %v", e)
			}
		}
		return
	}
	t.memFileHooks.WUnlock(&fh)
}

// putMemPid 将 pid 写入内核 mem_target_pids map，用于按 tgid 过滤采样。
func (t *Tracer) putMemPid(pid libpf.PID) error {
	if t.memTargetPids == nil {
		return nil
	}
	key := uint32(pid)
	one := uint8(1)
	return t.memTargetPids.Update(unsafe.Pointer(&key), unsafe.Pointer(&one), cebpf.UpdateAny)
}

// delMemPid 将 pid 从内核 mem_target_pids map 删除。
func (t *Tracer) delMemPid(pid libpf.PID) {
	if t.memTargetPids == nil {
		return
	}
	key := uint32(pid)
	_ = t.memTargetPids.Delete(unsafe.Pointer(&key))
}

// fileIdent 返回文件的 dev+inode 标识，作为按文件去重挂载的 key。
func fileIdent(path string) (util.OnDiskFileIdentifier, error) {
	info, err := os.Stat(path)
	if err != nil {
		return util.OnDiskFileIdentifier{}, err
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		return util.OnDiskFileIdentifier{}, fmt.Errorf("failed to get stat_t for %s", path)
	}
	return util.OnDiskFileIdentifier{DeviceID: sys.Dev, InodeNum: sys.Ino}, nil
}

func (t *Tracer) monitorMemProfilePids(keys *[]uint32, manualTrigger bool) {
	if t.memProfileBlock.Load() == 0 {
		return
	}

	// Allocates a full copy each cycle — acceptable for small PID sets.
	pids := t.profilingFilter.MemFilter().Snapshot()

	currentTargetPids := map[libpf.PID]struct{}{}
	for pid, add := range pids {
		if pid == 0 {
			continue
		}
		if !add {
			t.detachMemProfile(pid)
			continue
		}
		currentTargetPids[pid] = struct{}{}
		if t.hasMemProfileHooks(pid) {
			continue
		}
		// 首次尝试由任意触发源驱动；失败后的重试仅由 ticker 触发，
		// 保证重试严格按 MonitorInterval 的节奏进行，而不是被高频 PID 事件打满次数。
		if manualTrigger && t.hasFailedMemProfile(pid) {
			continue
		}
		*keys = append(*keys, pid.Hash32())
		if err := t.triggerMemProfile(process.New(pid)); err != nil {
			mh := t.memProfileHooks.WLock()
			entry := (*mh)[pid]
			if entry == nil {
				entry = &memProfileEntry{}
				(*mh)[pid] = entry
			}
			entry.failCount++
			log.Debugf("failed to trigger memprofile for process %v (attempt %d/%d): %v",
				pid, entry.failCount, maxMemProfileRetries, err)
			t.memProfileHooks.WUnlock(&mh)
		}
	}
	log.Debugf("apply mem profiling target pids: %v", maps.Keys(currentTargetPids))
	var deletedPids []libpf.PID
	mh := t.memProfileHooks.RLock()
	for pid := range *mh {
		if _, has := currentTargetPids[pid]; !has {
			deletedPids = append(deletedPids, pid)
		}
	}
	t.memProfileHooks.RUnlock(&mh)
	t.detachMemProfile(deletedPids...)
}

func (t *Tracer) SyncMemProfileBlock(block uint64) error {
	t.memProfileBlock.Store(block)
	// 复用SystemConfig传递内存采样上报的阈值
	syscfg := C.SystemConfig{
		mem_profile_threshold: C.u64(block),
	}
	keyMemConfig := uint32(1)
	err := t.ebpfMaps["system_config"].Update(unsafe.Pointer(&keyMemConfig), unsafe.Pointer(&syscfg),
		cebpf.UpdateAny)
	if err != nil {
		log.Errorf("config memprofile block failed: %v", err)
		return err
	}
	return nil
}

func (t *Tracer) startHotspotMemProfiling(meta *processmanager.MemProfileMeta, cfg *hotspotmem.OTLPProfilerConfig) error {
	if meta.MajorVersion == 0 {
		lanVerStr := fmt.Sprintf("%s", meta.ItData)
		if lanV := strings.Split(lanVerStr, " "); len(lanV) > 1 {
			for _, s := range lanV[1:] {
				if ver := strings.Split(s, "."); len(ver) > 1 {
					meta.MajorVersion, _ = strconv.Atoi(ver[0])
					meta.MinorVersion, _ = strconv.Atoi(ver[1])
					break
				}
			}
		}
	}
	// 需要java 11及以上才支持
	if meta.MajorVersion < 1 && meta.MinorVersion < 11 {
		return fmt.Errorf("unsupported hotspot-memprofile version: jdk-%d.%d", meta.MajorVersion, meta.MinorVersion)
	}

	if r, ok := t.reporter.(reporter.HotspotMemReporter); ok {
		err := r.StartHotspotMemProfiling(cfg)
		if err != nil {
			return err
		}
	}
	return nil
}

func parseGoVersion(r string) (int, int, error) {
	ver := strings.TrimPrefix(r, goVersionPrefix)

	if strings.HasPrefix(ver, "go") {
		v := strings.SplitN(ver[2:], ".", 3)
		var major, minor int
		var err error

		major, err = strconv.Atoi(v[0])
		if err != nil {
			return 0, 0, err
		}

		if len(v) >= 2 {
			minor, err = strconv.Atoi(v[1])
			if err != nil {
				return 0, 0, err
			}
		}
		return major, minor, nil
	}
	return 0, 0, ErrVersionNotFound
}
