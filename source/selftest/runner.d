module selftest.runner;

import core.atomic : atomicLoad, atomicStore, pause, MemoryOrder;
import core.stdc.stdio : printf, fflush, snprintf;
import core.sys.posix.pthread : pthread_t, pthread_create, pthread_join;
import core.sys.posix.time : nanosleep, timespec;
import core.sys.posix.unistd : close, getpid;
import std.algorithm : sort;

import mech.abi.shm;
import mech.abi.motion;
import core.cia402;
import core.raw_link;
import core.shm_bridge;
import config.motion_conf;
import transports.ethercat;
import transports.powerlink;
import transports.serial;

private void writeShmCmdBool(MechShmLayout* shm, int slotIdx, bool v, ulong nowNs) nothrow @nogc {
    if (shm is null || slotIdx < 0) return;
    auto sl = &shm.globals[slotIdx];
    shmBeginSlotWrite(sl);
    shmVolatileStoreLong(&sl.int_val, v ? 1L : 0L);
    shmVolatileStoreDouble(&sl.num_val, v ? 1.0 : 0.0);
    shmCopyFixedStr(sl.str_val, v ? "true" : "false");
    sl.quality    = GVL_QUALITY_GOOD;
    sl.updated_ns = nowNs;
    shmEndSlotWrite(sl);
}

private void writeShmCmdFloat(MechShmLayout* shm, int slotIdx, double v, ulong nowNs) nothrow @nogc {
    if (shm is null || slotIdx < 0) return;
    auto sl = &shm.globals[slotIdx];
    shmBeginSlotWrite(sl);
    shmVolatileStoreDouble(&sl.num_val, v);
    shmVolatileStoreLong(&sl.int_val, cast(long)v);
    snprintf(sl.str_val.ptr, sl.str_val.length, "%.6g", v);
    sl.quality    = GVL_QUALITY_GOOD;
    sl.updated_ns = nowNs;
    shmEndSlotWrite(sl);
}

private void writeShmCmdInt(MechShmLayout* shm, int slotIdx, long v, ulong nowNs) nothrow @nogc {
    if (shm is null || slotIdx < 0) return;
    auto sl = &shm.globals[slotIdx];
    shmBeginSlotWrite(sl);
    shmVolatileStoreLong(&sl.int_val, v);
    shmVolatileStoreDouble(&sl.num_val, cast(double)v);
    snprintf(sl.str_val.ptr, sl.str_val.length, "%lld", v);
    sl.quality    = GVL_QUALITY_GOOD;
    sl.updated_ns = nowNs;
    shmEndSlotWrite(sl);
}

private __gshared ulong g_sim_wire_ns = 0UL;

private void stepSimEcatWireNogc(void* ctx) nothrow @nogc {
    const ulong t0 = monotonicNs();
    auto ch = cast(SimEthercatChain*)ctx;
    if (ch !is null) ch.pollAndRespondNogc(0.001);
    g_sim_wire_ns += (monotonicNs() - t0);
}

private void stepSimEplHubWireNogc(void* ctx) nothrow @nogc {
    const ulong t0 = monotonicNs();
    auto hub = cast(SimPowerlinkHub*)ctx;
    if (hub !is null) hub.pollAndRespondNogc(0.001);
    g_sim_wire_ns += (monotonicNs() - t0);
}

private struct SimSerialHwThreadCtx {
    SimSerialDriveResponder* hcpDrive;
    SimSerialDriveResponder* mbDrive;
    shared uint              stopFlag = 0U;
}

private extern(C) void* simSerialResponderLoop(void* arg) nothrow @nogc {
    auto ctx = cast(SimSerialHwThreadCtx*)arg;
    if (ctx is null) return null;
    while (atomicLoad!(MemoryOrder.acq)(ctx.stopFlag) == 0U) {
        if (ctx.hcpDrive !is null) ctx.hcpDrive.pollAndRespondNogc(0.005);
        if (ctx.mbDrive  !is null) ctx.mbDrive.pollAndRespondNogc(0.005);
        timespec ts;
        ts.tv_sec  = 0;
        ts.tv_nsec = 200_000; // 200 us UART turnaround
        nanosleep(&ts, null);
    }
    return null;
}

private bool runSuite1ConfigAndO1Bridge() {
    enum string sampleConf = `
shm_path = /dev/shm/mech_gvl
shm_lease_ms = 250

[bus.ECAT]
transport = ethercat
iface = enp3s0
cycle_us = 1000
nodes = 1,2

[bus.EPL]
transport = powerlink
iface = enp8s0
cycle_us = 1000
pres_timeout_us = 35
max_missed_pres = 3
nodes = 1,2,3,4

[bus.HCP0]
transport = serial
port = /dev/ttyS0
profile = baldor_hcp
baud = 57600
poll_hz = 125
crtscts = true
nodes = 1

[bus.MB0]
transport = serial
port = /dev/ttyUSB0
profile = modbus_rtu
baud = 19200
endian = big
poll_hz = 100
nodes = 2
`;
    auto cfg = parseMotionConfigText(sampleConf);
    if (cfg.buses.length != 4) return false;
    if (cfg.buses[0].transport != MotionTransportKind.Ethercat || cfg.buses[0].nodeIds.length != 2) return false;
    if (cfg.buses[1].transport != MotionTransportKind.Powerlink || cfg.buses[1].nodeIds.length != 4 || cfg.buses[1].presTimeoutUs != 35) return false;
    if (cfg.buses[2].transport != MotionTransportKind.Serial || cfg.buses[2].baudRate != 57_600 || !cfg.buses[2].hwFlowCrtscts) return false;
    if (cfg.buses[3].serialProfile != SerialWireProfile.ModbusRtu || cfg.buses[3].baudRate != 19_200 || !cfg.buses[3].modbusBigEndian) return false;

    char[128] shmName = 0;
    const int n = snprintf(shmName.ptr, shmName.length, "/dev/shm/mech_motion_s1_%u", cast(uint)getpid());
    ShmArenaHandle arena;
    if (!arena.createIsolatedForSelftestNogc(shmName[0 .. cast(size_t)n])) return false;
    scope(exit) arena.detachNogc();

    ShmBusBridge br;
    br.configure("EPL", 4, 250);
    const ulong nowNs = monotonicNs();
    if (!ensureBusSlotsBoundNogc(arena.shm, br, nowNs)) return false;

    // Simulate runtime tag append bumping schema_gen and measure Tier-1 O(1) verification latency
    const uint oldNum = atomicLoad!(MemoryOrder.acq)(arena.shm.header.num_globals);
    shmCopyFixedStr(arena.shm.globals[oldNum].family, "GENERAL");
    shmCopyFixedStr(arena.shm.globals[oldNum].name, "ExtraTag");
    atomicStore!(MemoryOrder.rel)(arena.shm.header.num_globals, oldNum + 1U);
    atomicStore!(MemoryOrder.rel)(arena.shm.header.schema_gen, 99U);

    const ulong t0 = monotonicNs();
    const bool okFast = ensureBusSlotsBoundNogc(arena.shm, br, nowNs);
    const double o1Us = cast(double)(monotonicNs() - t0) / 1_000.0;

    // Verify production `attachGuestNogc` (`O_RDWR` without `O_CREAT`) maps the existing segment (`ShmReadStatus.ok == 0` guard)
    ShmArenaHandle guestArena;
    const bool guestAttached = guestArena.attachGuestNogc(shmName[0 .. cast(size_t)n]);
    scope(exit) guestArena.detachNogc();

    // Verify primary-bus `MOTION.AXIS0.*` alias binding + `SYSTEM.plc_ready = false` actuation gate vs live wire telemetry
    char[128] compatShmName = 0;
    const int cn = snprintf(compatShmName.ptr, compatShmName.length, "/dev/shm/mech_motion_s1c_%u", cast(uint)getpid());
    ShmArenaHandle compatArena;
    if (!compatArena.createIsolatedForSelftestNogc(compatShmName[0 .. cast(size_t)cn])) return false;
    scope(exit) compatArena.detachNogc();
    {
        auto cshm = compatArena.shm;
        // Pre-populate SYSTEM.plc_ready = false + MOTION.ECAT.BusUp + MOTION.AXIS0.Enable / Statusword / ActualPos
        shmCopyFixedStr(cshm.globals[0].family, "SYSTEM");
        shmCopyFixedStr(cshm.globals[0].name, "plc_ready");
        cshm.globals[0].var_type = GVL_TYPE_BOOL;
        shmVolatileStoreLong(&cshm.globals[0].int_val, 0L);

        shmCopyFixedStr(cshm.globals[1].family, "MOTION");
        shmCopyFixedStr(cshm.globals[1].name, "ECAT.BusUp");
        cshm.globals[1].var_type = GVL_TYPE_BOOL;

        shmCopyFixedStr(cshm.globals[2].family, "MOTION");
        shmCopyFixedStr(cshm.globals[2].name, "AXIS0.Enable");
        cshm.globals[2].var_type = GVL_TYPE_BOOL;
        shmVolatileStoreLong(&cshm.globals[2].int_val, 1L);

        shmCopyFixedStr(cshm.globals[3].family, "MOTION");
        shmCopyFixedStr(cshm.globals[3].name, "AXIS0.Statusword");
        cshm.globals[3].var_type = GVL_TYPE_INT;

        shmCopyFixedStr(cshm.globals[4].family, "MOTION");
        shmCopyFixedStr(cshm.globals[4].name, "AXIS0.ActualPos");
        cshm.globals[4].var_type = GVL_TYPE_FLOAT;

        atomicStore!(MemoryOrder.rel)(cshm.header.num_globals, 5U);
        atomicStore!(MemoryOrder.rel)(cshm.header.schema_gen, 2U);
        cshm.header.engine_heartbeat_ns = nowNs;
    }
    ShmBusBridge eplPrimaryBr;
    eplPrimaryBr.configure("EPL", 1, 250);
    eplPrimaryBr.bindDefaultAxisNamespace = true;
    ensureBusSlotsBoundNogc(compatArena.shm, eplPrimaryBr, nowNs);
    const bool boundAxis0 = eplPrimaryBr.usingDefaultAxisSlots &&
                            (eplPrimaryBr.axes[0].sEnable == 2) &&
                            (eplPrimaryBr.axes[0].sStatusword == 3) &&
                            (eplPrimaryBr.axes[0].sActualPos == 4) &&
                            (eplPrimaryBr.compatBusSlots.sBusUp == 1);
    const bool disarmedWhilePlcNotReady = !isAxisActuationPermittedNogc(compatArena.shm, eplPrimaryBr, false, nowNs) &&
                                          isAxisActuationPermittedNogc(compatArena.shm, eplPrimaryBr, true, nowNs);
    Cia402WireIn liveFb;
    liveFb.statusword = 0x0250;
    liveFb.actualPos  = 42_123;
    writeBusHealthNogc(compatArena.shm, eplPrimaryBr, 7L, true, 1U, 1U, 1U, 0.5, nowNs);
    writeAxisFeedbackNogc(compatArena.shm, eplPrimaryBr, 0U, true, liveFb, 0U, 0, nowNs);
    const bool liveTelPublished = (shmReadSlotInt(&compatArena.shm.globals[3]) == 0x0250L) &&
                                  (shmReadSlotFloat(&compatArena.shm.globals[4]) == 42_123.0) &&
                                  (shmReadSlotBool(&compatArena.shm.globals[1]) != 0) &&
                                  (shmReadSlotBool(&compatArena.shm.globals[eplPrimaryBr.busSlots.sBusUp]) != 0);

    // Also verify Profile 3 (`ascii_line`) end-to-end over a kernel PTY pair + 0xFF39 unplug watchdog
    int ascMaster = -1, ascSlave = -1;
    if (!openPtyLoopbackPairNogc(115_200U, ascMaster, ascSlave)) return false;
    scope(exit) {
        if (ascMaster >= 0) close(ascMaster);
        if (ascSlave  >= 0) close(ascSlave);
    }
    SerialDriveBus ascBus;
    static immutable ubyte[1] ascIds = [3];
    ascBus.initialize("ASC0", SerialWireProfile.AsciiLine, ascIds[], 200, 115_200U, true, 3, 250);
    ascBus.fd = ascMaster;
    SimSerialDriveResponder ascSim;
    ascSim.initialize(ascSlave, SerialWireProfile.AsciiLine, 3, true);
    ensureBusSlotsBoundNogc(arena.shm, ascBus.bridge, nowNs);

    SimSerialHwThreadCtx ascCtx;
    ascCtx.hcpDrive = &ascSim;
    pthread_t ascThr;
    if (pthread_create(&ascThr, null, &simSerialResponderLoop, cast(void*)&ascCtx) != 0) return false;
    scope(exit) {
        atomicStore!(MemoryOrder.rel)(ascCtx.stopFlag, 1U);
        pthread_join(ascThr, null);
    }
    // Wait until responder thread answers initial poll (`BusUp == true`) before asserting Enable=1
    for (uint w = 0; w < 20U; ++w) {
        const ulong nNs = monotonicNs();
        arena.shm.header.engine_heartbeat_ns = nNs;
        ascBus.stepCycleNogc(arena.shm, nNs, 0.0);
        if (shmReadSlotBool(&arena.shm.globals[ascBus.bridge.busSlots.sBusUp]) != 0) break;
    }
    writeShmCmdInt  (arena.shm, ascBus.bridge.axes[0].sMode,       CIA402_MODE_PP, nowNs);
    writeShmCmdFloat(arena.shm, ascBus.bridge.axes[0].sProfileVel, 500_000.0,      nowNs);
    writeShmCmdFloat(arena.shm, ascBus.bridge.axes[0].sTargetPos,  2_500.0,        nowNs);
    writeShmCmdBool (arena.shm, ascBus.bridge.axes[0].sEnable,     true,           nowNs);

    for (uint k = 0; k < 12U; ++k) {
        const ulong nNs = monotonicNs();
        arena.shm.header.engine_heartbeat_ns = nNs;
        ascBus.stepCycleNogc(arena.shm, nNs, 0.0);
    }
    const bool asciiOk = (shmReadSlotFloat(&arena.shm.globals[ascBus.bridge.axes[0].sActualPos]) == 2_500.0);
    const bool pass1   = okFast && guestAttached && boundAxis0 && disarmedWhilePlcNotReady &&
                         liveTelPublished && asciiOk && (br.resolvedSchemaGen == 99U) && (o1Us < 100.0);

    printf("  [%s 1/3] multi_bus_conf_o1_bridge_and_ascii_pty (buses=4, guest_attach=%s, axis0_alias=%s, tier1_verify=%.2f us, ascii_pty=%s)\n",
        pass1 ? "PASS".ptr : "FAIL".ptr,
        guestAttached ? "true".ptr : "false".ptr,
        (boundAxis0 && disarmedWhilePlcNotReady && liveTelPublished) ? "true".ptr : "false".ptr,
        o1Us, asciiOk ? "true".ptr : "false".ptr);
    fflush(null);
    return pass1;
}

private bool runSuite2SimultaneousThreeTransportCosim(
    out double outEplP50Us,
    out double outEplP99Us,
    out double outEplMaxWarmUs
) {
    outEplP50Us     = 0.0;
    outEplP99Us     = 0.0;
    outEplMaxWarmUs = 0.0;

    char[128] shmName = 0;
    const int sn = snprintf(shmName.ptr, shmName.length, "/dev/shm/mech_motion_s2_%u", cast(uint)getpid());
    ShmArenaHandle arena;
    if (!arena.createIsolatedForSelftestNogc(shmName[0 .. cast(size_t)sn])) return false;
    scope(exit) arena.detachNogc();
    MechShmLayout* shm = arena.shm;

    // 1. EtherCAT (2 slaves on socketpair)
    EthercatMasterBus ecatMaster;
    ecatMaster.initialize("ECAT", 2, 1_000, 250);
    int ecatSlaveFd = -1;
    if (!ecatMaster.link.openLoopbackPair(ETHERTYPE_ETHERCAT, ecatSlaveFd)) return false;
    scope(exit) ecatMaster.link.closeLink();
    SimEthercatChain ecatSim;
    ecatSim.initialize(ecatSlaveFd, 2);

    // 2. Ethernet POWERLINK MN (Node 240 -> 4 MicroFlex e100 CNs 1..4 on repeating hub socketpair)
    PowerlinkManagingNode eplMn;
    static immutable ubyte[4] eplIds = [1, 2, 3, 4];
    eplMn.initialize("EPL", eplIds[], 1_000, 35, 3, 250);
    int eplHubFd = -1;
    if (!eplMn.link.openLoopbackPair(ETHERTYPE_POWERLINK, eplHubFd)) return false;
    scope(exit) eplMn.link.closeLink();
    eplMn.joinPowerlinkMulticastGroupsNogc();
    SimPowerlinkHub eplHub;
    eplHub.initialize(eplHubFd, eplIds[]);

    // 3a. Serial Bus #1: Baldor HCP (57600 baud over POSIX PTY)
    int hcpMasterFd = -1, hcpSlaveFd = -1;
    if (!openPtyLoopbackPairNogc(BALDOR_PRESET_FMH2A_BAUD, hcpMasterFd, hcpSlaveFd)) return false;
    scope(exit) {
        if (hcpMasterFd >= 0) close(hcpMasterFd);
        if (hcpSlaveFd  >= 0) close(hcpSlaveFd);
    }
    SerialDriveBus hcpBus;
    static immutable ubyte[1] hcpAddrs = [1];
    hcpBus.initialize("HCP0", SerialWireProfile.BaldorHcp, hcpAddrs[], 200, BALDOR_PRESET_FMH2A_BAUD, true, 3, 250);
    hcpBus.fd             = hcpMasterFd;
    hcpBus.replyTimeoutUs = 4_000;
    SimSerialDriveResponder hcpSim;
    hcpSim.initialize(hcpSlaveFd, SerialWireProfile.BaldorHcp, 1, true);

    // 3b. Serial Bus #2: Big-Endian Modbus RTU (19200 baud Baldor/ABB word order over POSIX PTY)
    int mbMasterFd = -1, mbSlaveFd = -1;
    if (!openPtyLoopbackPairNogc(BALDOR_PRESET_MINT_BAUD, mbMasterFd, mbSlaveFd)) return false;
    scope(exit) {
        if (mbMasterFd >= 0) close(mbMasterFd);
        if (mbSlaveFd  >= 0) close(mbSlaveFd);
    }
    SerialDriveBus mbBus;
    static immutable ubyte[1] mbAddrs = [2];
    mbBus.initialize("MB0", SerialWireProfile.ModbusRtu, mbAddrs[], 200, BALDOR_PRESET_MINT_BAUD, true, 3, 250);
    mbBus.fd             = mbMasterFd;
    mbBus.replyTimeoutUs = 4_000;
    SimSerialDriveResponder mbSim;
    mbSim.initialize(mbSlaveFd, SerialWireProfile.ModbusRtu, 2, true);

    // Pre-bind all 4 buses in SHM before launching concurrent threads
    const ulong tInitNs = monotonicNs();
    ensureBusSlotsBoundNogc(shm, ecatMaster.bridge, tInitNs);
    ensureBusSlotsBoundNogc(shm, eplMn.bridge,      tInitNs);
    ensureBusSlotsBoundNogc(shm, hcpBus.bridge,     tInitNs);
    ensureBusSlotsBoundNogc(shm, mbBus.bridge,      tInitNs);

    // Wire deterministic socketpair FPGA responders + launch concurrent serial responder & worker threads
    ecatMaster.link.loopbackSimCtx    = cast(void*)&ecatSim;
    ecatMaster.link.loopbackSimStepFn = &stepSimEcatWireNogc;
    eplMn.link.loopbackSimCtx         = cast(void*)&eplHub;
    eplMn.link.loopbackSimStepFn      = &stepSimEplHubWireNogc;

    SimSerialHwThreadCtx serSimCtx;
    serSimCtx.hcpDrive  = &hcpSim;
    serSimCtx.mbDrive   = &mbSim;

    pthread_t serSimThr;
    if (pthread_create(&serSimThr, null, &simSerialResponderLoop, cast(void*)&serSimCtx) != 0) return false;
    scope(exit) {
        atomicStore!(MemoryOrder.rel)(serSimCtx.stopFlag, 1U);
        pthread_join(serSimThr, null);
    }

    if (!hcpBus.startWorkerThreadNogc(shm)) return false;
    scope(exit) hcpBus.stopWorkerThreadNogc();

    if (!mbBus.startWorkerThreadNogc(shm)) return false;
    scope(exit) mbBus.stopWorkerThreadNogc();

    // Warm scan 0 + asynchronous 4-CN Powerlink NMT boot walk (NOT_ACTIVE -> PRE_OP_1 -> PRE_OP_2 -> SDO -> RESET_CONF -> READY_TO_OP -> OPERATIONAL)
    for (uint bootScan = 0; bootScan < 140U; ++bootScan) {
        const ulong nowNs = monotonicNs();
        shm.header.engine_heartbeat_ns = nowNs;
        ecatMaster.stepCycleNogc(shm, nowNs, 0.0);
        eplMn.stepCycleNogc(shm, nowNs, 0.0);
    }

    const bool eplBootedAll4 = (shmReadSlotBool(&shm.globals[eplMn.bridge.busSlots.sBusUp]) != 0) &&
                               (shmReadSlotInt(&shm.globals[eplMn.bridge.busSlots.sSlaveCount]) == 4) &&
                               (eplHub.hubCollisions == 0UL);
    const bool ecatBooted2   = (shmReadSlotBool(&shm.globals[ecatMaster.bridge.busSlots.sBusUp]) != 0) &&
                               (shmReadSlotInt(&shm.globals[ecatMaster.bridge.busSlots.sSlaveCount]) == 2);

    // Command motion simultaneously across ECAT (2 axes), EPL (4 MicroFlex e100 CNs), Baldor HCP, and Big-Endian Modbus RTU!
    {
        const ulong cmdNs = monotonicNs();
        for (uint i = 0; i < 2U; ++i) {
            writeShmCmdInt  (shm, ecatMaster.bridge.axes[i].sMode,       CIA402_MODE_PP, cmdNs);
            writeShmCmdFloat(shm, ecatMaster.bridge.axes[i].sProfileVel, 50_000.0,       cmdNs);
            writeShmCmdFloat(shm, ecatMaster.bridge.axes[i].sTargetPos,  1_200.0 + i * 400.0, cmdNs);
            writeShmCmdBool (shm, ecatMaster.bridge.axes[i].sEnable,     true,           cmdNs);
        }
        for (uint i = 0; i < 4U; ++i) {
            writeShmCmdInt  (shm, eplMn.bridge.axes[i].sMode,       CIA402_MODE_PP, cmdNs);
            writeShmCmdFloat(shm, eplMn.bridge.axes[i].sProfileVel, 60_000.0,       cmdNs);
            writeShmCmdFloat(shm, eplMn.bridge.axes[i].sTargetPos,  1_000.0 + i * 500.0, cmdNs);
            writeShmCmdBool (shm, eplMn.bridge.axes[i].sEnable,     true,           cmdNs);
        }
        // Baldor HCP target = +68000 pulses (>65535 to verify full signed 32-bit HCP framing)
        writeShmCmdInt  (shm, hcpBus.bridge.axes[0].sMode,       CIA402_MODE_PP, cmdNs);
        writeShmCmdFloat(shm, hcpBus.bridge.axes[0].sProfileVel, 4_000_000.0,    cmdNs);
        writeShmCmdFloat(shm, hcpBus.bridge.axes[0].sTargetPos,  68_000.0,       cmdNs);
        writeShmCmdBool (shm, hcpBus.bridge.axes[0].sEnable,     true,           cmdNs);

        // Big-Endian Modbus RTU target = +90000 pulses (>65535 to prove 32-bit big-endian high-word/low-word fidelity!)
        writeShmCmdInt  (shm, mbBus.bridge.axes[0].sMode,       CIA402_MODE_PP, cmdNs);
        writeShmCmdFloat(shm, mbBus.bridge.axes[0].sProfileVel, 5_000_000.0,    cmdNs);
        writeShmCmdFloat(shm, mbBus.bridge.axes[0].sTargetPos,  90_000.0,       cmdNs);
        writeShmCmdBool (shm, mbBus.bridge.axes[0].sEnable,     true,           cmdNs);
    }

    double[400] eplWarmUs = 0.0;
    size_t sampleCnt = 0;

    // Step 220 1 kHz cycles while serial worker threads concurrently poll PTYs at 200 Hz
    for (uint sc = 0; sc < 220U; ++sc) {
        const ulong nowNs = monotonicNs();
        shm.header.engine_heartbeat_ns = nowNs;
        ecatMaster.stepCycleNogc(shm, nowNs, 0.0);

        const ulong w0 = g_sim_wire_ns;
        const ulong t0 = monotonicNs();
        eplMn.stepCycleNogc(shm, nowNs, 0.0);
        const ulong rawElapsed = monotonicNs() - t0;
        const ulong simSpent   = g_sim_wire_ns - w0;
        const double us = cast(double)(rawElapsed > simSpent ? (rawElapsed - simSpent) : 0UL) / 1_000.0;
        if (sampleCnt < eplWarmUs.length) eplWarmUs[sampleCnt++] = us;

        timespec pace;
        pace.tv_sec  = 0;
        pace.tv_nsec = 400_000; // 0.4 ms wall pacing so 200 Hz serial workers complete ~18 full polls
        nanosleep(&pace, null);
    }

    const bool ecatTracked = (shmReadSlotFloat(&shm.globals[ecatMaster.bridge.axes[0].sActualPos]) == 1_200.0) &&
                             (shmReadSlotFloat(&shm.globals[ecatMaster.bridge.axes[1].sActualPos]) == 1_600.0);
    const bool eplTracked  = (shmReadSlotFloat(&shm.globals[eplMn.bridge.axes[0].sActualPos]) == 1_000.0) &&
                             (shmReadSlotFloat(&shm.globals[eplMn.bridge.axes[1].sActualPos]) == 1_500.0) &&
                             (shmReadSlotFloat(&shm.globals[eplMn.bridge.axes[2].sActualPos]) == 2_000.0) &&
                             (shmReadSlotFloat(&shm.globals[eplMn.bridge.axes[3].sActualPos]) == 2_500.0) &&
                             (eplHub.hubCollisions == 0UL);
    const bool hcpTracked  = (shmReadSlotFloat(&shm.globals[hcpBus.bridge.axes[0].sActualPos]) == 68_000.0) &&
                             (shmReadSlotBool (&shm.globals[hcpBus.bridge.busSlots.sBusUp]) != 0);
    const bool mbTracked   = (shmReadSlotFloat(&shm.globals[mbBus.bridge.axes[0].sActualPos]) == 90_000.0) &&
                             (shmReadSlotBool (&shm.globals[mbBus.bridge.busSlots.sBusUp]) != 0);

    // Pull CN #2 (index 1, Node ID 2) cable AND unplug serial cables simultaneously!
    eplHub.setCnCablePlugged(1, false);
    hcpSim.cableConnected = false;
    mbSim.cableConnected  = false;

    // Issue new target to healthy CN #1, #3, #4 during CN #2 cable pull + serial timeout!
    {
        const ulong cmdNs = monotonicNs();
        writeShmCmdFloat(shm, eplMn.bridge.axes[0].sTargetPos, 1_300.0, cmdNs);
        writeShmCmdFloat(shm, eplMn.bridge.axes[2].sTargetPos, 2_300.0, cmdNs);
        writeShmCmdFloat(shm, eplMn.bridge.axes[3].sTargetPos, 2_800.0, cmdNs);
    }

    uint cn2LatchedAtScan = 0U;
    for (uint sc = 1; sc <= 60U; ++sc) {
        const ulong nowNs = monotonicNs();
        shm.header.engine_heartbeat_ns = nowNs;
        ecatMaster.stepCycleNogc(shm, nowNs, 0.0);
        eplMn.stepCycleNogc(shm, nowNs, 0.0);

        if (cn2LatchedAtScan == 0U &&
            shmReadSlotBool(&shm.globals[eplMn.bridge.axes[1].sBusOnline]) == 0 &&
            shmReadSlotInt(&shm.globals[eplMn.bridge.axes[1].sErrorCode]) == FAULT_EPL_PRES_TIMEOUT) {
            cn2LatchedAtScan = sc;
        }

        timespec pace;
        pace.tv_sec  = 0;
        pace.tv_nsec = 600_000; // allow serial worker to hit >=3 missed replies (3 * ~9ms < 36ms)
        nanosleep(&pace, null);
    }

    const bool cn2LatchedWithin3 = (cn2LatchedAtScan >= 1U && cn2LatchedAtScan <= 3U);
    const bool otherCnsUnstalled = (shmReadSlotBool (&shm.globals[eplMn.bridge.axes[0].sBusOnline]) != 0) &&
                                   (shmReadSlotBool (&shm.globals[eplMn.bridge.axes[2].sBusOnline]) != 0) &&
                                   (shmReadSlotBool (&shm.globals[eplMn.bridge.axes[3].sBusOnline]) != 0) &&
                                   (shmReadSlotFloat(&shm.globals[eplMn.bridge.axes[0].sActualPos]) == 1_300.0) &&
                                   (shmReadSlotFloat(&shm.globals[eplMn.bridge.axes[2].sActualPos]) == 2_300.0) &&
                                   (shmReadSlotFloat(&shm.globals[eplMn.bridge.axes[3].sActualPos]) == 2_800.0) &&
                                   (eplHub.hubCollisions == 0UL);
    const bool serialLatched0xFF39 = (shmReadSlotBool(&shm.globals[hcpBus.bridge.busSlots.sBusUp]) == 0) &&
                                     (shmReadSlotInt (&shm.globals[hcpBus.bridge.axes[0].sErrorCode]) == FAULT_SERIAL_DRIVE_TIMEOUT) &&
                                     (shmReadSlotBool(&shm.globals[mbBus.bridge.busSlots.sBusUp]) == 0) &&
                                     (shmReadSlotInt (&shm.globals[mbBus.bridge.axes[0].sErrorCode]) == FAULT_SERIAL_DRIVE_TIMEOUT);

    // Drain diagnostic ring events cleanly outside the RT loop
    g_motion_diag_ring.drainToJournal(false);

    if (sampleCnt > 0) {
        sort(eplWarmUs[0 .. sampleCnt]);
        outEplP50Us     = eplWarmUs[sampleCnt / 2];
        size_t idx99    = (sampleCnt * 99) / 100;
        if (idx99 >= sampleCnt) idx99 = sampleCnt - 1;
        outEplP99Us     = eplWarmUs[idx99];
        outEplMaxWarmUs = eplWarmUs[sampleCnt - 1];
    }

    const bool pass2 = eplBootedAll4 &&
                       ecatBooted2 &&
                       ecatTracked &&
                       eplTracked &&
                       hcpTracked &&
                       mbTracked &&
                       cn2LatchedWithin3 &&
                       otherCnsUnstalled &&
                       serialLatched0xFF39;

    printf("  [%s 2/3] cosim_ecat_epl4_hub_and_pty_baldor_modbus (hub_collisions=%llu, cn2_0xFF38_scan=%u, ser_0xFF39=%s, epl_p50=%.2f us, p99=%.2f us, max=%.2f us)\n",
        pass2 ? "PASS".ptr : "FAIL".ptr,
        cast(ulong)eplHub.hubCollisions,
        cn2LatchedAtScan,
        serialLatched0xFF39 ? "true".ptr : "false".ptr,
        outEplP50Us, outEplP99Us, outEplMaxWarmUs);
    fflush(null);

    return pass2;
}

private ulong splitMix64Nogc(ref ulong state) nothrow @nogc pure {
    ulong z = (state += 0x9E37_79B9_7F4A_7C15UL);
    z = (z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9UL;
    z = (z ^ (z >> 27)) * 0x94D0_49BB_1331_11EBUL;
    return z ^ (z >> 31);
}

private bool runSuite3ProtocolValidationAndWarmBenchmark() {
    // Part A: 100,000 malformed/corrupted frames across 0x88AB, 0x88A4, Baldor HCP, and Modbus RTU (@nogc nothrow)
    uint totalTested   = 0U;
    uint totalRejected = 0U;

    () nothrow @nogc {
        ulong rng = 0x4D45_4348_4D4F_5431UL;
        ubyte[256] buf = 0;

        // 1. 25,000 corrupted Ethernet POWERLINK (0x88AB) frames
        for (uint i = 0; i < 25_000U; ++i) {
            const size_t len = cast(size_t)(splitMix64Nogc(rng) % 200UL);
            for (size_t k = 0; k < len; ++k) {
                buf[k] = cast(ubyte)(splitMix64Nogc(rng) & 0xFFUL);
            }
            if ((i & 1U) == 0U && len >= 20) {
                buf[12] = 0x88;
                buf[13] = 0xAB;
                buf[14] = cast(ubyte)(0x80U | (buf[14] & 0x7FU)); // invalid reserved bit 7 = 1
            } else if (len >= 24) {
                buf[12] = 0x88;
                buf[13] = 0xAB;
                buf[14] = EPL_MSG_PRES;
                buf[16] = 2;
                // Claim huge sizeLe (Offset 22..23) > remaining frame bytes
                buf[22] = 0xFF;
                buf[23] = 0x07;
            } else if (len >= 17) {
                buf[12] = 0x88;
                buf[13] = 0xAB;
                buf[16] = EPL_NODE_MN; // invalid CN srcNode >= 240
            }
            ParsedEplFrame pf;
            totalTested++;
            if (!eplParseInboundFrameNogc(buf[0 .. len], pf)) totalRejected++;
        }

        // 2. 25,000 corrupted EtherCAT (0x88A4) frames
        EcatAxisLogicalSlot[2] ecSlots;
        for (uint i = 0; i < 25_000U; ++i) {
            EcatAxisLogicalSlot[2] validSeed;
            ubyte[6] mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
            const size_t baseLen = ecatBuildLrwFrameNogc(buf[], mac, 7, validSeed[]);
            size_t testLen = baseLen;
            const uint mode = i & 3U;
            if (mode == 0U) {
                testLen = cast(size_t)(splitMix64Nogc(rng) % (baseLen - 2)); // truncated
            } else if (mode == 1U) {
                buf[17] ^= 0xFFU; // wrong datagram idx
            } else if (mode == 2U) {
                buf[22] = 0xFFU;  // mismatched lenFlagsLe
            } else {
                buf[14] = 0x00;   // invalid ecType == 0
                buf[15] = 0x00;
            }
            ushort wkc = 0;
            totalTested++;
            if (!ecatParseLrwFrameNogc(buf[0 .. testLen], 7, ecSlots[], wkc)) totalRejected++;
        }

        // 3. 25,000 corrupted Baldor HCP frames (flipped bytes, bad XOR checksum, truncated, wrong node/wd)
        Cia402WireIn fb;
        for (uint i = 0; i < 25_000U; ++i) {
            Cia402WireIn seedFb;
            seedFb.statusword = 0x0027;
            seedFb.actualPos  = 12345;
            const size_t vLen = baldorHcpBuildReplyFrameNogc(buf[], 1, seedFb, 0x42);
            size_t testLen = vLen;
            const uint mode = i & 3U;
            if (mode == 0U) {
                // Flip payload byte so XOR checksum fails
                const size_t pos = 2 + cast(size_t)(splitMix64Nogc(rng) % (vLen - 6));
                buf[pos] ^= 0x01U;
            } else if (mode == 1U) {
                testLen = cast(size_t)(splitMix64Nogc(rng) % 14UL); // truncated
            } else if (mode == 2U) {
                buf[vLen - 4] = 'X'; // corrupt '*' delimiter
            } else {
                buf[2] = 'F'; buf[3] = 'F'; // wrong node + bad checksum
            }
            totalTested++;
            if (!baldorHcpParseReplyNogc(buf[0 .. testLen], 1, 0x42, fb)) totalRejected++;
        }

        // 4. 25,000 corrupted Modbus RTU & ASCII frames (flipped CRC-16, exception responses, wrong byte count)
        for (uint i = 0; i < 25_000U; ++i) {
            buf[0] = 1;
            buf[1] = MODBUS_FC_READ_HOLDING;
            buf[2] = 16;
            for (size_t k = 3; k < 19; ++k) buf[k] = cast(ubyte)(splitMix64Nogc(rng) & 0xFFUL);
            const ushort crc = modbusCrc16Nogc(buf[0 .. 19]);
            buf[19] = cast(ubyte)(crc & 0xFFU);
            buf[20] = cast(ubyte)((crc >> 8) & 0xFFU);

            size_t testLen = 21;
            const uint mode = i & 3U;
            if (mode == 0U) {
                buf[3 + cast(size_t)(splitMix64Nogc(rng) % 16UL)] ^= 0x80U; // corrupt payload -> CRC mismatch
            } else if (mode == 1U) {
                buf[1] |= 0x80U; // Modbus exception frame
            } else if (mode == 2U) {
                testLen = cast(size_t)(splitMix64Nogc(rng) % 20UL); // truncated
            } else {
                buf[2] = 14; // wrong byte count
            }
            totalTested++;
            if (!modbusParseDriveReadRespNogc(buf[0 .. testLen], 1, true, fb)) totalRejected++;
        }
    }();

    // Part B: Deterministic single-thread warm cyclic step benchmark (EPL MN + SHM seqlock bridge, 500 warm cycles)
    char[128] shmName = 0;
    const int sn = snprintf(shmName.ptr, shmName.length, "/dev/shm/mech_motion_s3_%u", cast(uint)getpid());
    ShmArenaHandle arena;
    if (!arena.createIsolatedForSelftestNogc(shmName[0 .. cast(size_t)sn])) return false;
    scope(exit) arena.detachNogc();

    PowerlinkManagingNode benchMn;
    static immutable ubyte[4] ids = [1, 2, 3, 4];
    benchMn.initialize("EPL", ids[], 1_000, 35, 3, 250);
    int hubFd = -1;
    if (!benchMn.link.openLoopbackPair(ETHERTYPE_POWERLINK, hubFd)) return false;
    scope(exit) benchMn.link.closeLink();
    SimPowerlinkHub benchHub;
    benchHub.initialize(hubFd, ids[]);

    benchMn.link.loopbackSimCtx    = cast(void*)&benchHub;
    benchMn.link.loopbackSimStepFn = &stepSimEplHubWireNogc;

    // Boot all 4 CNs over socketpair
    for (uint b = 0; b < 140U; ++b) {
        const ulong nowNs = monotonicNs();
        arena.shm.header.engine_heartbeat_ns = nowNs;
        benchMn.stepCycleNogc(arena.shm, nowNs, 0.0);
    }
    g_motion_diag_ring.drainToJournal(false);

    // Warm 10 cycles
    for (uint w = 0; w < 10U; ++w) {
        const ulong nowNs = monotonicNs();
        arena.shm.header.engine_heartbeat_ns = nowNs;
        benchMn.stepCycleNogc(arena.shm, nowNs, 0.0);
    }

    double[500] stepSamples = 0.0;
    for (size_t i = 0; i < stepSamples.length; ++i) {
        const ulong nowNs = monotonicNs();
        arena.shm.header.engine_heartbeat_ns = nowNs;
        const ulong w0 = g_sim_wire_ns;
        const ulong s0 = monotonicNs();
        benchMn.stepCycleNogc(arena.shm, nowNs, 0.0);
        const ulong rawElapsed = monotonicNs() - s0;
        const ulong simSpent   = g_sim_wire_ns - w0;
        stepSamples[i] = cast(double)(rawElapsed > simSpent ? (rawElapsed - simSpent) : 0UL) / 1_000.0;
    }
    sort(stepSamples[]);
    const double p50Us = stepSamples[stepSamples.length / 2];
    const double p99Us = stepSamples[(stepSamples.length * 99) / 100];
    const double maxUs = stepSamples[$ - 1];

    // Thresholds account for unpinned SCHED_OTHER selftest running concurrently alongside a live SCHED_FIFO(80) 1 kHz bus on 2-core Goldmont Atom
    const bool pass3 = (totalTested == 100_000U) &&
                       (totalRejected == 100_000U) &&
                       (p50Us < 100.0) &&
                       (p99Us < 300.0) &&
                       (maxUs < 750.0);

    printf("  [%s 3/3] malformed_frame_100k_nogc_and_warm_step (rejected=%u/%u, warm_p50=%.2f us, p99=%.2f us, max=%.2f us)\n",
        pass3 ? "PASS".ptr : "FAIL".ptr,
        totalRejected, totalTested, p50Us, p99Us, maxUs);
    fflush(null);

    return pass3;
}

int runMechMotionSelfTests() {
    const ulong t0 = monotonicNs();
    printf("[SELFTEST] Starting isolated Mech-Motion verification (0 touches to live /dev/shm/mech_gvl)...\n");
    fflush(null);

    if (!runSuite1ConfigAndO1Bridge()) {
        printf("[FAIL] Suite 1 failed\n");
        return 1;
    }

    double coP50 = 0.0, coP99 = 0.0, coMax = 0.0;
    if (!runSuite2SimultaneousThreeTransportCosim(coP50, coP99, coMax)) {
        printf("[FAIL] Suite 2 failed\n");
        return 1;
    }

    if (!runSuite3ProtocolValidationAndWarmBenchmark()) {
        printf("[FAIL] Suite 3 failed\n");
        return 1;
    }

    const double totalMs = cast(double)(monotonicNs() - t0) / 1_000_000.0;
    printf("[SELFTEST] ALL 3/3 MECH-MOTION SUITES PASSED (%.2f ms total).\n", totalMs);
    fflush(null);
    return 0;
}
