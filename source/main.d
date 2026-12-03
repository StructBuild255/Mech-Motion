module main;

import core.atomic : atomicLoad, atomicStore, MemoryOrder;
import core.stdc.signal : signal, SIGINT, SIGTERM;
import core.stdc.stdio : printf, fprintf, stderr, fflush;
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
import core.raw_link : monotonicNs;
import core.shm_bridge;
import config.motion_conf;
import transports.ethercat;
import transports.powerlink;
import transports.serial;
import selftest.runner : runMechMotionSelfTests;

enum string MECH_MOTION_VERSION = "0.1.0";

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
    MotionTransportKind   kind = MotionTransportKind.None;
    uint                  cycleUs = 1_000;
    MechShmLayout*        shm = null;
    EthercatMasterBus     ecat;
    PowerlinkManagingNode epl;
    pthread_t             thr;
    bool                  started = false;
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

        if (ctx.kind == MotionTransportKind.Ethercat) {
            ctx.ecat.stepCycleNogc(ctx.shm, nowNs, jitterUs);
        } else if (ctx.kind == MotionTransportKind.Powerlink) {
            ctx.epl.stepCycleNogc(ctx.shm, nowNs, jitterUs);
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
            return 0;
        } else if (a == "--help" || a == "-h") {
            printf("Usage: mech-motiond [--config <path>] [--shm <path>] [--selftest] [--discover-json] [--version]\n");
            return 0;
        } else if (a == "--selftest") {
            return runMechMotionSelfTests();
        } else if (a == "--discover-json") {
            if (args.length != 2) {
                fprintf(stderr, "[mech-motiond] --discover-json accepts no extra arguments\n");
                return 2;
            }
            discoverOnly = true;
        } else if (a == "--config" && i + 1 < args.length) {
            confPath = args[++i];
        } else if (a == "--shm" && i + 1 < args.length) {
            shmOverride = args[++i];
        } else {
            fprintf(stderr, "[mech-motiond] Unknown argument: %.*s\n", cast(int)a.length, a.ptr);
            return 2;
        }
    }

    auto cfg = loadMotionDaemonConfig(confPath);
    if (shmOverride.length > 0) cfg.shmPath = shmOverride;
    if (discoverOnly) {
        return runDiscoverJson(cfg.discoveryPath);
    }

    uint activeBuses = 0U;
    foreach (ref b; cfg.buses) {
        if (b.enabled && b.transport != MotionTransportKind.None &&
            b.ifaceOrPort.length > 0 && b.ifaceOrPort != "none") {
            activeBuses++;
        }
    }
    if (activeBuses == 0U) {
        printf("[mech-motiond] Zero active motion buses configured in %.*s; exiting cleanly.\n",
            cast(int)confPath.length, confPath.ptr);
        return 0;
    }

    signal(SIGINT,  &onSignalStop);
    signal(SIGTERM, &onSignalStop);
    mlockall(MCL_CURRENT | MCL_FUTURE);

    ShmArenaHandle arena;
    while (atomicLoad!(MemoryOrder.acq)(g_shutdown_req) == 0U) {
        if (arena.attachGuestNogc(cfg.shmPath)) break;
        timespec waitShm;
        waitShm.tv_sec  = 0;
        waitShm.tv_nsec = 250_000_000; // Wait 250 ms for Mech-Studio to publish /dev/shm/mech_gvl
        nanosleep(&waitShm, null);
    }
    if (!arena.isAttached()) return 0;
    scope(exit) arena.detachNogc();

    RtEthWorkerCtx[MAX_CONFIGURED_BUSES] ethWorkers;
    SerialDriveBus[MAX_CONFIGURED_BUSES] serWorkers;
    size_t nEth = 0, nSer = 0;

    foreach (ref b; cfg.buses) {
        if (!b.enabled || b.transport == MotionTransportKind.None ||
            b.ifaceOrPort.length == 0 || b.ifaceOrPort == "none") {
            continue;
        }
        if (b.transport == MotionTransportKind.Ethercat && nEth < ethWorkers.length) {
            auto w = &ethWorkers[nEth];
            w.kind    = MotionTransportKind.Ethercat;
            w.cycleUs = b.cycleUs;
            w.shm     = arena.shm;
            w.ecat.initialize(b.busId, cast(uint)b.nodeIds.length, b.cycleUs, cfg.shmLeaseMs);
            w.ecat.rxTimeoutUs  = b.rxTimeoutUs;
            w.ecat.maxMissedWkc = b.maxMissedFrames;
            w.ecat.link.openRawInterface(b.ifaceOrPort, ETHERTYPE_ETHERCAT, true);
            ensureBusSlotsBoundNogc(arena.shm, w.ecat.bridge, monotonicNs());
            if (pthread_create(&w.thr, null, &rtEthernetCyclicThread, cast(void*)w) == 0) {
                w.started = true;
                nEth++;
            }
        } else if (b.transport == MotionTransportKind.Powerlink && nEth < ethWorkers.length) {
            auto w = &ethWorkers[nEth];
            w.kind    = MotionTransportKind.Powerlink;
            w.cycleUs = b.cycleUs;
            w.shm     = arena.shm;
            w.epl.initialize(b.busId, b.nodeIds, b.cycleUs, b.presTimeoutUs, b.maxMissedFrames, cfg.shmLeaseMs);
            if (w.epl.link.openRawInterface(b.ifaceOrPort, ETHERTYPE_POWERLINK, true)) {
                w.epl.joinPowerlinkMulticastGroupsNogc();
            }
            ensureBusSlotsBoundNogc(arena.shm, w.epl.bridge, monotonicNs());
            if (pthread_create(&w.thr, null, &rtEthernetCyclicThread, cast(void*)w) == 0) {
                w.started = true;
                nEth++;
            }
        } else if (b.transport == MotionTransportKind.Serial && nSer < serWorkers.length) {
            auto s = &serWorkers[nSer];
            s.initialize(b.busId, b.serialProfile, b.nodeIds, b.pollHz, b.baudRate, b.modbusBigEndian, b.maxMissedFrames, cfg.shmLeaseMs);
            s.hwFlowCrtscts  = b.hwFlowCrtscts;
            s.replyTimeoutUs = b.replyTimeoutUs;
            s.fd             = openSerialDeviceNogc(b.ifaceOrPort, b.baudRate, b.hwFlowCrtscts);
            s.ownsFd         = (s.fd >= 0);
            ensureBusSlotsBoundNogc(arena.shm, s.bridge, monotonicNs());
            if (s.startWorkerThreadNogc(arena.shm)) {
                nSer++;
            }
        }
    }

    // Non-RT housekeeping loop: drains lock-free RT diagnostic events outside cyclic threads
    while (atomicLoad!(MemoryOrder.acq)(g_shutdown_req) == 0U) {
        g_motion_diag_ring.drainToJournal(true);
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
    return 0;
}
