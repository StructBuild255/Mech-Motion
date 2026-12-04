module main;

import core.atomic : atomicLoad, atomicStore, MemoryOrder;
import core.stdc.signal : signal, SIGINT, SIGTERM;
import core.stdc.stdio : printf, fprintf, stderr, fflush;
import core.stdc.string : strerror;
import core.sys.linux.sys.mman : mlockall, MCL_CURRENT, MCL_FUTURE;
import core.sys.posix.pthread : pthread_t, pthread_create, pthread_join;
import core.sys.posix.sched : sched_param;
import core.sys.posix.time : clock_gettime, CLOCK_MONOTONIC, timespec, nanosleep;
import std.file : dirEntries, SpanMode, exists, mkdirRecurse, writeFile = write;
import std.path : baseName, dirName;
import std.string : startsWith;

import build_info : MECH_GIT_COMMIT, MECH_BUILD_UTC;
import mech.abi : MECH_ABI_VERSION;
import mech.abi.shm : MechShmLayout, MECH_SHM_TOTAL_BYTES;
import mech.abi.motion : isDefaultEcatBus;
import core.raw_link : monotonicNs;
import core.shm_bridge;
import config.motion_conf;
import transports.ethercat;
import transports.powerlink;
import transports.serial;
import selftest.runner : runMechMotionSelfTests;

enum string MECH_MOTION_VERSION = "0.1.1";

private extern(C) int clock_nanosleep(int clock_id, int flags, const(timespec)* rqtp, timespec* rmtp) nothrow @nogc;
private extern(C) int pthread_setschedparam(pthread_t thread, int policy, const(sched_param)* param) nothrow @nogc;
private extern(C) pthread_t pthread_self() nothrow @nogc;

private enum int LINUX_TIMER_ABSTIME = 1;
private enum int LINUX_SCHED_FIFO    = 1;

private shared uint g_shutdown_req = 0U;

private extern(C) void onSignalStop(int) nothrow @nogc {
    atomicStore!(MemoryOrder.rel)(g_shutdown_req, 1U);
}

private struct RtEthWorkerCtx {
    MotionTransportKind    kind = MotionTransportKind.None;
    uint                   cycleUs = 1_000;
    shared(MechShmLayout*) shm = null;
    EthercatMasterBus      ecat;
    PowerlinkManagingNode  epl;
    pthread_t              thr;
    bool                   started = false;
}

private void publishShmToAllWorkersNogc(
    RtEthWorkerCtx[] ethWorkers,
    size_t nEth,
    SerialDriveBus[] serWorkers,
    size_t nSer,
    MechShmLayout* shmPtr
) nothrow @nogc {
    for (size_t i = 0; i < nEth; ++i) {
        atomicStore!(MemoryOrder.rel)(ethWorkers[i].shm, cast(shared(MechShmLayout*))shmPtr);
    }
    for (size_t i = 0; i < nSer; ++i) {
        serWorkers[i].setWorkerShmNogc(shmPtr);
    }
}

private void logShmAttached(const ref ShmArenaHandle arena, const(char)[] shmPath) nothrow {
    if (arena.shm is null) return;
    const uint ng = atomicLoad!(MemoryOrder.acq)(arena.shm.header.num_globals);
    const uint sg = atomicLoad!(MemoryOrder.acq)(arena.shm.header.schema_gen);
    fprintf(stderr,
        "[mech-motiond][INFO] Attached SHM backplane: path=%.*s addr=%p size=%zuB inode=%llu globals=%u schema_gen=%u\n",
        cast(int)shmPath.length, shmPath.ptr,
        cast(const(void)*)arena.shm,
        arena.mappedBytes,
        cast(ulong)arena.inode,
        ng,
        sg);
    fflush(stderr);
}

private void logShmStandbyFailure(const ref ShmArenaHandle arena, const(char)[] shmPath) nothrow {
    const(char)* errStr = arena.lastErrno != 0 ? strerror(arena.lastErrno) : "n/a".ptr;
    fprintf(stderr,
        "[mech-motiond][WARN] SHM backplane not attached (%s): path=%.*s errno=%d (%s); physical buses remain active with outputs disarmed\n",
        shmAttachOutcomeLabel(arena.lastOutcome),
        cast(int)shmPath.length, shmPath.ptr,
        arena.lastErrno,
        errStr !is null ? errStr : "unknown".ptr);
    fflush(stderr);
}

private const(char)* transportKindLabel(MotionTransportKind k) nothrow @nogc pure {
    final switch (k) {
        case MotionTransportKind.None:      return "none".ptr;
        case MotionTransportKind.Ethercat:  return "ethercat".ptr;
        case MotionTransportKind.Powerlink: return "powerlink".ptr;
        case MotionTransportKind.Serial:    return "serial".ptr;
    }
}

private extern(C) void* rtEthernetCyclicThread(void* arg) nothrow @nogc {
    auto ctx = cast(RtEthWorkerCtx*)arg;
    if (ctx is null) return null;

    // Pre-touch 32 KiB RT thread stack and attempt SCHED_FIFO(80)
    ubyte[32_768] stackWarm = 0;
    stackWarm[0] = stackWarm[$ - 1];

    sched_param sp;
    sp.sched_priority = 80;
    pthread_setschedparam(pthread_self(), LINUX_SCHED_FIFO, &sp);

    const ulong periodNs = cast(ulong)(ctx.cycleUs >= 200 ? ctx.cycleUs : 1_000U) * 1_000UL;
    timespec nextWake;
    clock_gettime(CLOCK_MONOTONIC, &nextWake);
    ulong expectedNs = cast(ulong)nextWake.tv_sec * 1_000_000_000UL + cast(ulong)nextWake.tv_nsec;

    while (atomicLoad!(MemoryOrder.acq)(g_shutdown_req) == 0U) {
        expectedNs += periodNs;
        nextWake.tv_sec  = cast(typeof(nextWake.tv_sec))(expectedNs / 1_000_000_000UL);
        nextWake.tv_nsec = cast(typeof(nextWake.tv_nsec))(expectedNs % 1_000_000_000UL);
        clock_nanosleep(CLOCK_MONOTONIC, LINUX_TIMER_ABSTIME, &nextWake, null);

        const ulong nowNs = monotonicNs();
        const double jitterUs = nowNs > expectedNs
            ? cast(double)(nowNs - expectedNs) / 1_000.0
            : 0.0;

        auto curShm = cast(MechShmLayout*)atomicLoad!(MemoryOrder.acq)(ctx.shm);
        if (ctx.kind == MotionTransportKind.Ethercat) {
            ctx.ecat.stepCycleNogc(curShm, nowNs, jitterUs);
        } else if (ctx.kind == MotionTransportKind.Powerlink) {
            ctx.epl.stepCycleNogc(curShm, nowNs, jitterUs);
        }
    }
    return null;
}

private int runDiscoverJson(string outPath) {
    string[] nics;
    if (exists("/sys/class/net")) {
        foreach (de; dirEntries("/sys/class/net", SpanMode.shallow)) {
            string n = baseName(de.name);
            if (n == "lo" || n.startsWith("docker") || n.startsWith("veth") || n.startsWith("mech")) continue;
            nics ~= n;
        }
    }
    string[] ttys;
    if (exists("/dev")) {
        foreach (de; dirEntries("/dev", SpanMode.shallow)) {
            string n = baseName(de.name);
            if (n.startsWith("ttyUSB") || n.startsWith("ttyACM") ||
                (n.startsWith("ttyS") && n.length <= 6)) {
                ttys ~= "/dev/" ~ n;
            }
        }
    }

    string json = "{\n  \"daemon\": \"mech-motiond\",\n  \"version\": \"" ~ MECH_MOTION_VERSION ~ "\",\n  \"interfaces\": [";
    foreach (i, nic; nics) {
        if (i > 0) json ~= ", ";
        json ~= "\"" ~ nic ~ "\"";
    }
    json ~= "],\n  \"serial_ports\": [";
    foreach (i, tty; ttys) {
        if (i > 0) json ~= ", ";
        json ~= "\"" ~ tty ~ "\"";
    }
    json ~= "]\n}\n";

    if (outPath.length > 0) {
        try {
            string parent = dirName(outPath);
            if (parent.length > 0 && !exists(parent)) mkdirRecurse(parent);
            writeFile(outPath, json);
        } catch (Exception) {}
    }
    printf("%.*s", cast(int)json.length, json.ptr);
    fflush(null);
    return 0;
}

int main(string[] args) {
    string confPath = "/etc/mech/motion.conf";
    string shmOverride = "";
    bool   discoverOnly = false;

    for (size_t i = 1; i < args.length; ++i) {
        const string a = args[i];
        if (a == "--version" || a == "-V") {
            printf("mech-motiond %s (commit=%s, built=%s, Mech-ABI %s, shm_v3=%uB)\n",
                MECH_MOTION_VERSION.ptr, MECH_GIT_COMMIT.ptr, MECH_BUILD_UTC.ptr,
                MECH_ABI_VERSION.ptr, cast(uint)MECH_SHM_TOTAL_BYTES);
            fflush(null);
            return 0;
        } else if (a == "--help" || a == "-h") {
            printf("Usage: mech-motiond [--config <path>] [--shm <path>] [--selftest] [--discover-json] [--version]\n");
            fflush(null);
            return 0;
        } else if (a == "--selftest") {
            return runMechMotionSelfTests();
        } else if (a == "--discover-json") {
            if (args.length != 2) {
                fprintf(stderr, "[mech-motiond] --discover-json accepts no extra arguments\n");
                fflush(stderr);
                return 2;
            }
            discoverOnly = true;
        } else if (a == "--config" && i + 1 < args.length) {
            confPath = args[++i];
        } else if (a == "--shm" && i + 1 < args.length) {
            shmOverride = args[++i];
        } else {
            fprintf(stderr, "[mech-motiond] Unknown argument: %.*s\n", cast(int)a.length, a.ptr);
            fflush(stderr);
            return 2;
        }
    }

    auto cfg = loadMotionDaemonConfig(confPath);
    if (shmOverride.length > 0) cfg.shmPath = shmOverride;
    if (discoverOnly) {
        return runDiscoverJson(cfg.discoveryPath);
    }

    uint activeBuses = 0U;
    bool hasDefaultEcatBus = false;
    foreach (ref b; cfg.buses) {
        if (b.enabled && b.transport != MotionTransportKind.None &&
            b.ifaceOrPort.length > 0 && b.ifaceOrPort != "none") {
            activeBuses++;
            if (isDefaultEcatBus(b.busId)) hasDefaultEcatBus = true;
        }
    }
    if (activeBuses == 0U) {
        printf("[mech-motiond] Zero active motion buses configured in %.*s; exiting cleanly.\n",
            cast(int)confPath.length, confPath.ptr);
        fflush(null);
        return 0;
    }

    fprintf(stderr,
        "[mech-motiond][INFO] Starting mech-motiond %s (commit=%s, built=%s, Mech-ABI %s, shm_v3=%uB)\n",
        MECH_MOTION_VERSION.ptr, MECH_GIT_COMMIT.ptr, MECH_BUILD_UTC.ptr,
        MECH_ABI_VERSION.ptr, cast(uint)MECH_SHM_TOTAL_BYTES);
    fprintf(stderr,
        "[mech-motiond][INFO] Config=%.*s shm_path=%.*s shm_lease_ms=%u active_buses=%u\n",
        cast(int)confPath.length, confPath.ptr,
        cast(int)cfg.shmPath.length, cfg.shmPath.ptr,
        cfg.shmLeaseMs, activeBuses);
    foreach (ref b; cfg.buses) {
        if (!b.enabled || b.transport == MotionTransportKind.None ||
            b.ifaceOrPort.length == 0 || b.ifaceOrPort == "none") {
            continue;
        }
        fprintf(stderr,
            "[mech-motiond][INFO] Active bus [%.*s]: transport=%s target=%.*s cycle_us=%u nodes=%zu\n",
            cast(int)b.busId.length, b.busId.ptr,
            transportKindLabel(b.transport),
            cast(int)b.ifaceOrPort.length, b.ifaceOrPort.ptr,
            b.cycleUs, b.nodeIds.length);
    }
    fflush(stderr);

    signal(SIGINT,  &onSignalStop);
    signal(SIGTERM, &onSignalStop);
    mlockall(MCL_CURRENT | MCL_FUTURE);

    // Non-blocking initial SHM attach attempt (physical buses start immediately even if SHM is not yet present!)
    ShmArenaHandle   arena;
    ShmAttachOutcome lastLoggedOutcome = ShmAttachOutcome.ok;
    int              lastLoggedErrno   = 0;

    if (arena.attachGuestNogc(cfg.shmPath)) {
        logShmAttached(arena, cfg.shmPath);
    } else {
        lastLoggedOutcome = arena.lastOutcome;
        lastLoggedErrno   = arena.lastErrno;
        logShmStandbyFailure(arena, cfg.shmPath);
    }
    scope(exit) arena.detachNogc();

    RtEthWorkerCtx[MAX_CONFIGURED_BUSES] ethWorkers;
    SerialDriveBus[MAX_CONFIGURED_BUSES] serWorkers;
    size_t nEth = 0, nSer = 0;
    bool assignedDefaultAxisAlias = hasDefaultEcatBus;

    foreach (ref b; cfg.buses) {
        if (!b.enabled || b.transport == MotionTransportKind.None ||
            b.ifaceOrPort.length == 0 || b.ifaceOrPort == "none") {
            continue;
        }
        const bool bindPrimaryDefaultAxes = !assignedDefaultAxisAlias;
        if (bindPrimaryDefaultAxes) assignedDefaultAxisAlias = true;

        if (b.transport == MotionTransportKind.Ethercat && nEth < ethWorkers.length) {
            auto w = &ethWorkers[nEth];
            w.kind    = MotionTransportKind.Ethercat;
            w.cycleUs = b.cycleUs;
            atomicStore!(MemoryOrder.rel)(w.shm, cast(shared(MechShmLayout*))arena.shm);
            w.ecat.initialize(b.busId, cast(uint)b.nodeIds.length, b.cycleUs, cfg.shmLeaseMs);
            w.ecat.rxTimeoutUs  = b.rxTimeoutUs;
            w.ecat.maxMissedWkc = b.maxMissedFrames;
            if (w.ecat.link.openRawInterface(b.ifaceOrPort, ETHERTYPE_ETHERCAT, true)) {
                const auto m = w.ecat.link.localMac;
                fprintf(stderr,
                    "[mech-motiond][INFO] Bound AF_PACKET raw socket: bus=%.*s iface=%.*s ifindex=%d ethertype=0x%04X mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
                    cast(int)b.busId.length, b.busId.ptr,
                    cast(int)b.ifaceOrPort.length, b.ifaceOrPort.ptr,
                    w.ecat.link.ifindex, cast(uint)ETHERTYPE_ETHERCAT,
                    m[0], m[1], m[2], m[3], m[4], m[5]);
            } else {
                const(char)* es = w.ecat.link.lastErrno != 0 ? strerror(w.ecat.link.lastErrno) : "failed".ptr;
                fprintf(stderr,
                    "[mech-motiond][ERR] Failed to bind AF_PACKET on %.*s (bus=%.*s): errno=%d (%s)%s\n",
                    cast(int)b.ifaceOrPort.length, b.ifaceOrPort.ptr,
                    cast(int)b.busId.length, b.busId.ptr,
                    w.ecat.link.lastErrno, es !is null ? es : "unknown".ptr,
                    w.ecat.link.usbRejected ? " [USB NIC rejected]".ptr : "".ptr);
            }
            fflush(stderr);
            if (arena.shm !is null) ensureBusSlotsBoundNogc(arena.shm, w.ecat.bridge, monotonicNs());
            if (pthread_create(&w.thr, null, &rtEthernetCyclicThread, cast(void*)w) == 0) {
                w.started = true;
                nEth++;
            }
        } else if (b.transport == MotionTransportKind.Powerlink && nEth < ethWorkers.length) {
            auto w = &ethWorkers[nEth];
            w.kind    = MotionTransportKind.Powerlink;
            w.cycleUs = b.cycleUs;
            atomicStore!(MemoryOrder.rel)(w.shm, cast(shared(MechShmLayout*))arena.shm);
            w.epl.initialize(b.busId, b.nodeIds, b.cycleUs, b.presTimeoutUs, b.maxMissedFrames, cfg.shmLeaseMs);
            w.epl.bridge.bindDefaultAxisNamespace = bindPrimaryDefaultAxes;
            if (w.epl.link.openRawInterface(b.ifaceOrPort, ETHERTYPE_POWERLINK, true)) {
                const bool mcastOk = w.epl.joinPowerlinkMulticastGroupsNogc();
                const auto m = w.epl.link.localMac;
                fprintf(stderr,
                    "[mech-motiond][INFO] Bound AF_PACKET raw socket: bus=%.*s iface=%.*s ifindex=%d ethertype=0x%04X mac=%02x:%02x:%02x:%02x:%02x:%02x mcast=%s\n",
                    cast(int)b.busId.length, b.busId.ptr,
                    cast(int)b.ifaceOrPort.length, b.ifaceOrPort.ptr,
                    w.epl.link.ifindex, cast(uint)ETHERTYPE_POWERLINK,
                    m[0], m[1], m[2], m[3], m[4], m[5],
                    mcastOk ? "joined".ptr : "partial".ptr);
            } else {
                const(char)* es = w.epl.link.lastErrno != 0 ? strerror(w.epl.link.lastErrno) : "failed".ptr;
                fprintf(stderr,
                    "[mech-motiond][ERR] Failed to bind AF_PACKET on %.*s (bus=%.*s): errno=%d (%s)%s\n",
                    cast(int)b.ifaceOrPort.length, b.ifaceOrPort.ptr,
                    cast(int)b.busId.length, b.busId.ptr,
                    w.epl.link.lastErrno, es !is null ? es : "unknown".ptr,
                    w.epl.link.usbRejected ? " [USB NIC rejected]".ptr : "".ptr);
            }
            fflush(stderr);
            if (arena.shm !is null) ensureBusSlotsBoundNogc(arena.shm, w.epl.bridge, monotonicNs());
            if (pthread_create(&w.thr, null, &rtEthernetCyclicThread, cast(void*)w) == 0) {
                w.started = true;
                nEth++;
            }
        } else if (b.transport == MotionTransportKind.Serial && nSer < serWorkers.length) {
            auto s = &serWorkers[nSer];
            s.initialize(b.busId, b.serialProfile, b.nodeIds, b.pollHz, b.baudRate, b.modbusBigEndian, b.maxMissedFrames, cfg.shmLeaseMs);
            s.bridge.bindDefaultAxisNamespace = bindPrimaryDefaultAxes;
            s.hwFlowCrtscts  = b.hwFlowCrtscts;
            s.replyTimeoutUs = b.replyTimeoutUs;
            s.fd             = openSerialDeviceNogc(b.ifaceOrPort, b.baudRate, b.hwFlowCrtscts);
            s.ownsFd         = (s.fd >= 0);
            fprintf(stderr,
                "[mech-motiond][%s] Serial bus %.*s on %.*s (%u baud): fd=%d\n",
                s.fd >= 0 ? "INFO".ptr : "ERR".ptr,
                cast(int)b.busId.length, b.busId.ptr,
                cast(int)b.ifaceOrPort.length, b.ifaceOrPort.ptr,
                b.baudRate, s.fd);
            fflush(stderr);
            if (arena.shm !is null) ensureBusSlotsBoundNogc(arena.shm, s.bridge, monotonicNs());
            if (s.startWorkerThreadNogc(arena.shm)) {
                nSer++;
            }
        }
    }

    // Non-RT housekeeping loop (10 Hz): drains lock-free RT diagnostic ring & manages hot SHM attach/reload
    uint hkTick = 0U;
    while (atomicLoad!(MemoryOrder.acq)(g_shutdown_req) == 0U) {
        g_motion_diag_ring.drainToJournal(true);
        hkTick++;

        if (!arena.isAttached()) {
            if ((hkTick % 3U) == 0U) {
                if (arena.attachGuestNogc(cfg.shmPath)) {
                    lastLoggedOutcome = ShmAttachOutcome.ok;
                    lastLoggedErrno   = 0;
                    logShmAttached(arena, cfg.shmPath);
                    publishShmToAllWorkersNogc(ethWorkers[], nEth, serWorkers[], nSer, arena.shm);
                } else if (arena.lastOutcome != lastLoggedOutcome || arena.lastErrno != lastLoggedErrno) {
                    lastLoggedOutcome = arena.lastOutcome;
                    lastLoggedErrno   = arena.lastErrno;
                    logShmStandbyFailure(arena, cfg.shmPath);
                }
            }
        } else if ((hkTick % 5U) == 0U && !arena.isLiveInodeCurrentNogc()) {
            // Mech-Studio replaced /dev/shm/mech_gvl via atomic rename(); safely detach & hot-reattach
            publishShmToAllWorkersNogc(ethWorkers[], nEth, serWorkers[], nSer, null);
            timespec settle;
            settle.tv_sec  = 0;
            settle.tv_nsec = 3_000_000; // 3 ms (> 2 cyclic scans) before munmap
            nanosleep(&settle, null);
            arena.detachNogc();
            if (arena.attachGuestNogc(cfg.shmPath)) {
                lastLoggedOutcome = ShmAttachOutcome.ok;
                lastLoggedErrno   = 0;
                logShmAttached(arena, cfg.shmPath);
                publishShmToAllWorkersNogc(ethWorkers[], nEth, serWorkers[], nSer, arena.shm);
            } else {
                lastLoggedOutcome = arena.lastOutcome;
                lastLoggedErrno   = arena.lastErrno;
                logShmStandbyFailure(arena, cfg.shmPath);
            }
        }

        timespec ts;
        ts.tv_sec  = 0;
        ts.tv_nsec = 100_000_000; // 10 Hz housekeeping
        nanosleep(&ts, null);
    }

    for (size_t i = 0; i < nEth; ++i) {
        if (ethWorkers[i].started) {
            pthread_join(ethWorkers[i].thr, null);
            if (ethWorkers[i].kind == MotionTransportKind.Ethercat) ethWorkers[i].ecat.link.closeLink();
            else if (ethWorkers[i].kind == MotionTransportKind.Powerlink) ethWorkers[i].epl.link.closeLink();
        }
    }
    for (size_t i = 0; i < nSer; ++i) {
        serWorkers[i].stopWorkerThreadNogc();
        serWorkers[i].closePortNogc();
    }
    g_motion_diag_ring.drainToJournal(true);
    fprintf(stderr, "[mech-motiond][INFO] Clean shutdown complete.\n");
    fflush(stderr);
    return 0;
}
