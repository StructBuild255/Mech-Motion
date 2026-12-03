module transports.ethercat;

import core.stdc.string : memcpy, memset;
import mech.abi.shm : MechShmLayout;
import mech.abi.motion : MOTION_MAX_AXES;
import core.cia402;
import core.raw_link;
import core.shm_bridge;

enum ushort ETHERTYPE_ETHERCAT = 0x88A4;

enum ubyte ECAT_CMD_APRD = 0x01;
enum ubyte ECAT_CMD_APWR = 0x02;
enum ubyte ECAT_CMD_FPRD = 0x04;
enum ubyte ECAT_CMD_FPWR = 0x05;
enum ubyte ECAT_CMD_BRD  = 0x07;
enum ubyte ECAT_CMD_BWR  = 0x08;
enum ubyte ECAT_CMD_LRD  = 0x0A;
enum ubyte ECAT_CMD_LWR  = 0x0B;
enum ubyte ECAT_CMD_LRW  = 0x0C;

static immutable ubyte[6] ECAT_BROADCAST_MAC = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

align(1) struct EcatEthHeader {
    align(1):
    ubyte[6] dstMac;
    ubyte[6] srcMac;
    ushort   etherTypeBe; // 0xA488 on little-endian x86_64/arm64
}
static assert(EcatEthHeader.sizeof == 14);

align(1) struct EcatDatagramHeader {
    align(1):
    ubyte  cmd;
    ubyte  idx;
    uint   addrLe;
    ushort lenFlagsLe; // bits 0..10 = length, bit 15 = M
    ushort irqLe;
}
static assert(EcatDatagramHeader.sizeof == 10);

/// Combined 32-byte logical process-data slot per CiA 402 EtherCAT slave (`LRW` in-place exchange).
align(1) struct EcatAxisLogicalSlot {
    align(1):
    // Master -> Slave (RxPDO)
    ushort controlword;   // 0x6040
    byte   modeOfOp;      // 0x6060
    ubyte  pad0;
    int    targetPos;     // 0x607A
    int    targetVel;     // 0x60FF
    uint   profileVel;    // 0x6081
    uint   accel;         // 0x6083
    uint   decel;         // 0x6084
    uint   digitalOut;    // 0x60FE:01
    // Slave -> Master (TxPDO)
    ushort statusword;    // 0x6041
    ushort errorCode;     // 0x603F
    int    actualPos;     // 0x6064
    int    actualVel;     // 0x606C
    short  actualTorque;  // 0x6077
    byte   modeDisp;      // 0x6061
    ubyte  pad1;
    uint   digitalInputs; // 0x60FD
}
static assert(EcatAxisLogicalSlot.sizeof == 48);

/// Expedited CoE SDO mailbox payload (`FPWR`/`FPRD`) for startup parameter download.
align(1) struct EcatCoeExpeditedSdo {
    align(1):
    ushort mbxLenLe;
    ushort mbxAddrLe;
    ubyte  mbxChannelPrio;
    ubyte  mbxType;      // 0x03 = CoE
    ushort coeHeaderLe;  // 0x2000 = SDO Req, 0x3000 = SDO Res
    ubyte  sdoCmd;       // 0x23 = 4B write, 0x2B = 2B write, 0x40 = upload req, 0x60 = download ack
    ushort indexLe;
    ubyte  subIndex;
    uint   dataLe;
}
static assert(EcatCoeExpeditedSdo.sizeof == 16);

private ushort bswap16Nogc(ushort v) nothrow @nogc pure {
    return cast(ushort)((v >> 8) | (v << 8));
}

/// Build a pure-Dlang `0x88A4` `LRW` cyclic frame into caller buffer (`@nogc nothrow`).
size_t ecatBuildLrwFrameNogc(
    ubyte[] outBuf,
    const ref ubyte[6] srcMac,
    ubyte dgramIdx,
    const(EcatAxisLogicalSlot)[] slots
) nothrow @nogc pure {
    if (slots.length == 0 || slots.length > MOTION_MAX_AXES) return 0;
    const size_t dataBytes = slots.length * EcatAxisLogicalSlot.sizeof;
    const size_t dgramTotal = EcatDatagramHeader.sizeof + dataBytes + 2; // +2B WKC
    const size_t rawLen = EcatEthHeader.sizeof + 2 + dgramTotal;
    const size_t wireLen = rawLen < 60 ? 60 : rawLen;
    if (outBuf.length < wireLen) return 0;

    memset(outBuf.ptr, 0, wireLen);

    auto eth = cast(EcatEthHeader*)outBuf.ptr;
    eth.dstMac      = ECAT_BROADCAST_MAC;
    eth.srcMac      = srcMac;
    eth.etherTypeBe = bswap16Nogc(ETHERTYPE_ETHERCAT);

    // 2B EtherCAT Frame Header: length in bits 0..10, type = 0x1 (DLPDU) in bits 12..15
    const ushort ecHdr = cast(ushort)((dgramTotal & 0x07FFU) | (0x1U << 12));
    outBuf[14] = cast(ubyte)(ecHdr & 0xFFU);
    outBuf[15] = cast(ubyte)((ecHdr >> 8) & 0xFFU);

    auto dg = cast(EcatDatagramHeader*)(outBuf.ptr + 16);
    dg.cmd        = ECAT_CMD_LRW;
    dg.idx        = dgramIdx;
    dg.addrLe     = 0x0001_0000U;
    dg.lenFlagsLe = cast(ushort)(dataBytes & 0x07FFU);
    dg.irqLe      = 0;

    memcpy(outBuf.ptr + 26, slots.ptr, dataBytes);
    // Trailing 2B WKC initialized to 0
    outBuf[26 + dataBytes]     = 0;
    outBuf[26 + dataBytes + 1] = 0;
    return wireLen;
}

/// Strictly validate & parse an inbound `0x88A4` `LRW` frame (`@nogc nothrow`, fuzz-hardened).
bool ecatParseLrwFrameNogc(
    const(ubyte)[] frame,
    ubyte expectedIdx,
    EcatAxisLogicalSlot[] outSlots,
    out ushort outWkc
) nothrow @nogc pure {
    outWkc = 0;
    if (outSlots.length == 0 || outSlots.length > MOTION_MAX_AXES) return false;
    const size_t dataBytes  = outSlots.length * EcatAxisLogicalSlot.sizeof;
    const size_t dgramTotal = EcatDatagramHeader.sizeof + dataBytes + 2;
    const size_t minFrame   = EcatEthHeader.sizeof + 2 + dgramTotal;
    if (frame.length < minFrame || frame.length > 1522) return false;

    const auto eth = cast(const(EcatEthHeader)*)frame.ptr;
    if (eth.etherTypeBe != bswap16Nogc(ETHERTYPE_ETHERCAT)) return false;

    const ushort ecHdr  = cast(ushort)(frame[14] | (cast(ushort)frame[15] << 8));
    const ushort ecType = cast(ushort)((ecHdr >> 12) & 0x0FU);
    const size_t ecLen  = cast(size_t)(ecHdr & 0x07FFU);
    if (ecType != 0x01U || ecLen < dgramTotal || (16 + ecLen) > frame.length) return false;

    const auto dg = cast(const(EcatDatagramHeader)*)(frame.ptr + 16);
    if (dg.cmd != ECAT_CMD_LRW || dg.idx != expectedIdx) return false;

    const size_t dgLen = cast(size_t)(dg.lenFlagsLe & 0x07FFU);
    if (dgLen != dataBytes) return false;
    if (26 + dgLen + 2 > frame.length) return false;

    memcpy(outSlots.ptr, frame.ptr + 26, dataBytes);
    outWkc = cast(ushort)(frame[26 + dataBytes] | (cast(ushort)frame[26 + dataBytes + 1] << 8));
    return true;
}

/// Pure-Dlang `@nogc nothrow` EtherCAT cyclic master engine (`1 kHz`).
struct EthercatMasterBus {
    RawPacketLink link;
    ShmBusBridge  bridge;
    uint          slaveCount     = 1;
    uint          rxTimeoutUs    = 120;
    uint          maxMissedWkc   = 3;
    uint          missedWkcStreak = 0;
    ulong         wkcGlitches    = 0;
    ulong         cycleSeq       = 0;
    ubyte         rollingIdx     = 1;
    bool          busOnline      = false;
    double        dtSec          = 0.001;

    Cia402Sequencer[MOTION_MAX_AXES]     seq;
    Cia402WireIn[MOTION_MAX_AXES]        lastFb;
    uint[MOTION_MAX_AXES]                lastDout;
    ushort[MOTION_MAX_AXES]              latchedFault;
    EcatAxisLogicalSlot[MOTION_MAX_AXES] txSlots;
    EcatAxisLogicalSlot[MOTION_MAX_AXES] rxSlots;
    ubyte[1536]                          txFrameBuf = 0;
    ubyte[1536]                          rxFrameBuf = 0;

    void initialize(const(char)[] busId, uint nSlaves, uint cycleUs = 1000, uint leaseMs = 250) nothrow @nogc {
        slaveCount = (nSlaves >= 1 && nSlaves <= MOTION_MAX_AXES) ? nSlaves : 1U;
        dtSec      = (cycleUs >= 100 ? cast(double)cycleUs : 1000.0) / 1_000_000.0;
        bridge.configure(busId, slaveCount, leaseMs);
        missedWkcStreak = 0;
        wkcGlitches     = 0;
        cycleSeq        = 0;
        rollingIdx      = 1;
        busOnline       = false;
        for (uint i = 0; i < MOTION_MAX_AXES; ++i) {
            seq[i]          = Cia402Sequencer.init;
            lastFb[i]       = Cia402WireIn.init;
            lastDout[i]     = 0;
            latchedFault[i] = 0;
        }
    }

    /// Execute one deterministic `@nogc nothrow` EtherCAT `LRW` cycle and sync SHM slots.
    void stepCycleNogc(MechShmLayout* shm, ulong nowNs, double jitterUs = 0.0) nothrow @nogc {
        cycleSeq++;
        if (shm !is null) {
            ensureBusSlotsBoundNogc(shm, bridge, nowNs);
        }

        const bool simActive  = isStudioSimModeActiveNogc(shm);
        const bool hbExpired  = isStudioHeartbeatExpiredNogc(shm, bridge, nowNs);
        if (hbExpired && !bridge.leaseTripped) {
            bridge.leaseTripped = true;
            bridge.bumpDisarmGen();
            for (uint i = 0; i < slaveCount; ++i) {
                seq[i].resetOnBusLoss();
                if (shm !is null) disarmAxisCommandsInShmNogc(shm, bridge.axes[i], nowNs);
            }
            g_motion_diag_ring.enqueueNogc(DIAG_SEV_WARN, FAULT_ECAT_WKC_TIMEOUT,
                bridge.busSlice(), 0, "Studio engine_heartbeat_ns lease expired; disarmed EtherCAT outputs");
        } else if (!hbExpired && bridge.leaseTripped) {
            bridge.leaseTripped = false;
        }

        for (uint i = 0; i < slaveCount; ++i) {
            memset(&txSlots[i], 0, EcatAxisLogicalSlot.sizeof);
            if (simActive || hbExpired || shm is null) {
                txSlots[i].controlword = 0x0000;
                txSlots[i].targetPos   = lastFb[i].actualPos;
                lastDout[i]            = 0;
            } else {
                auto cmd = readAxisCommandSnapshotNogc(shm, bridge.axes[i]);
                if (cmd.faultReset) latchedFault[i] = 0;
                auto wOut = seq[i].step(cmd, lastFb[i], dtSec);
                txSlots[i].controlword = wOut.controlword;
                txSlots[i].modeOfOp    = wOut.modeOfOp;
                txSlots[i].targetPos   = wOut.targetPos;
                txSlots[i].targetVel   = wOut.targetVel;
                txSlots[i].profileVel  = wOut.profileVel;
                txSlots[i].accel       = wOut.accel;
                txSlots[i].decel       = wOut.decel;
                txSlots[i].digitalOut  = wOut.digitalOut;
                lastDout[i]            = wOut.digitalOut;
            }
        }

        const uint expectedWkc = slaveCount * 3U;
        uint actualWkc = 0U;
        bool validExchange = false;

        if (link.isOpen()) {
            // Drain any stale frames before transmitting current cycle's LRW
            while (link.recvFrameNonBlockingNogc(rxFrameBuf[]) > 0) {}

            const ubyte curIdx = rollingIdx++;
            const size_t txLen = ecatBuildLrwFrameNogc(txFrameBuf[], link.localMac, curIdx, txSlots[0 .. slaveCount]);
            if (txLen > 0 && link.sendFrameNogc(txFrameBuf[0 .. txLen])) {
                const ulong deadlineNs = nowNs + cast(ulong)rxTimeoutUs * 1_000UL;
                for (;;) {
                    const ptrdiff_t rn = link.recvFrameTimeoutNogc(rxFrameBuf[], rxTimeoutUs);
                    if (rn <= 0) break;
                    ushort rxWkc = 0;
                    if (ecatParseLrwFrameNogc(rxFrameBuf[0 .. cast(size_t)rn], curIdx, rxSlots[0 .. slaveCount], rxWkc)) {
                        actualWkc = rxWkc;
                        if (rxWkc == expectedWkc) {
                            validExchange = true;
                        }
                        break;
                    }
                    if (monotonicNs() >= deadlineNs) break;
                }
            }
        }

        if (validExchange) {
            if (!busOnline) {
                busOnline = true;
                for (uint i = 0; i < slaveCount; ++i) bridge.bumpAxisBootGen(i);
            }
            missedWkcStreak = 0;
            for (uint i = 0; i < slaveCount; ++i) {
                Cia402WireIn fb;
                fb.statusword    = rxSlots[i].statusword;
                fb.errorCode     = rxSlots[i].errorCode;
                fb.actualPos     = rxSlots[i].actualPos;
                fb.actualVel     = rxSlots[i].actualVel;
                fb.actualTorque  = rxSlots[i].actualTorque;
                fb.modeDisp      = rxSlots[i].modeDisp;
                fb.digitalInputs = rxSlots[i].digitalInputs;
                lastFb[i]        = fb;
                const ushort errOvr = seq[i].handshakeFaultCode != 0 ? seq[i].handshakeFaultCode : latchedFault[i];
                writeAxisFeedbackNogc(shm, bridge, i, !hbExpired, fb, lastDout[i], errOvr, nowNs);
            }
            writeBusHealthNogc(shm, bridge, cast(long)cycleSeq, true, slaveCount, expectedWkc, actualWkc, jitterUs, nowNs);
        } else {
            missedWkcStreak++;
            if (missedWkcStreak < maxMissedWkc && busOnline) {
                wkcGlitches++;
                // Ride through 1..2 single-frame glitches without dropping torque
                writeBusHealthNogc(shm, bridge, cast(long)cycleSeq, true, slaveCount, expectedWkc, actualWkc, jitterUs, nowNs);
                for (uint i = 0; i < slaveCount; ++i) {
                    writeAxisFeedbackNogc(shm, bridge, i, !hbExpired, lastFb[i], lastDout[i], latchedFault[i], nowNs);
                }
            } else {
                if (busOnline) {
                    busOnline = false;
                    bridge.bumpDisarmGen();
                    for (uint i = 0; i < slaveCount; ++i) {
                        seq[i].resetOnBusLoss();
                        latchedFault[i] = FAULT_ECAT_WKC_TIMEOUT;
                    }
                    g_motion_diag_ring.enqueueNogc(DIAG_SEV_ERROR, FAULT_ECAT_WKC_TIMEOUT,
                        bridge.busSlice(), 0, "EtherCAT WKC miss streak >= max_missed_wkc; latched 0xFF37");
                }
                writeBusHealthNogc(shm, bridge, cast(long)cycleSeq, false, 0U, expectedWkc, actualWkc, jitterUs, nowNs);
                for (uint i = 0; i < slaveCount; ++i) {
                    writeAxisFeedbackNogc(shm, bridge, i, false, lastFb[i], 0U, FAULT_ECAT_WKC_TIMEOUT, nowNs);
                }
            }
        }
    }
}

/// Deterministic `@nogc nothrow` simulated EtherCAT slave chain responder over `socketpair` for `--selftest`.
struct SimEthercatChain {
    int  slaveFd    = -1;
    uint slaveCount = 1;
    bool[MOTION_MAX_AXES] slavePlugged = true;
    SimCia402DrivePlant[MOTION_MAX_AXES] plants;
    ubyte[1536] rxBuf = 0;
    ubyte[1536] txBuf = 0;

    void initialize(int fd, uint nSlaves) nothrow @nogc {
        slaveFd    = fd;
        slaveCount = (nSlaves >= 1 && nSlaves <= MOTION_MAX_AXES) ? nSlaves : 1U;
        for (uint i = 0; i < MOTION_MAX_AXES; ++i) {
            slavePlugged[i] = true;
            plants[i]       = SimCia402DrivePlant.init;
            plants[i].digitalInputs = (1U << 2); // IN3 healthy permissive
        }
    }

    /// Poll and process any pending `0x88A4` `LRW` frames in `@nogc nothrow`.
    uint pollAndRespondNogc(double dtSec = 0.001) nothrow @nogc {
        if (slaveFd < 0) return 0U;
        RawPacketLink responder;
        responder.fd         = slaveFd;
        responder.isLoopback = true;

        uint processed = 0U;
        for (uint spin = 0; spin < 8U; ++spin) {
            const ptrdiff_t n = responder.recvFrameNonBlockingNogc(rxBuf[]);
            if (n <= 0) break;
            if (n < 28 || n > cast(ptrdiff_t)txBuf.length) continue;

            const auto eth = cast(const(EcatEthHeader)*)rxBuf.ptr;
            if (eth.etherTypeBe != bswap16Nogc(ETHERTYPE_ETHERCAT)) continue;
            const auto dg = cast(const(EcatDatagramHeader)*)(rxBuf.ptr + 16);
            if (dg.cmd != ECAT_CMD_LRW) continue;

            const size_t dataBytes = slaveCount * EcatAxisLogicalSlot.sizeof;
            if (26 + dataBytes + 2 > cast(size_t)n) continue;

            memcpy(txBuf.ptr, rxBuf.ptr, cast(size_t)n);
            ushort wkc = 0;
            auto slots = cast(EcatAxisLogicalSlot*)(txBuf.ptr + 26);
            for (uint i = 0; i < slaveCount; ++i) {
                if (!slavePlugged[i]) continue;
                Cia402WireOut rx;
                rx.controlword = slots[i].controlword;
                rx.modeOfOp    = slots[i].modeOfOp;
                rx.targetPos   = slots[i].targetPos;
                rx.targetVel   = slots[i].targetVel;
                rx.profileVel  = slots[i].profileVel;
                rx.accel       = slots[i].accel;
                rx.decel       = slots[i].decel;
                rx.digitalOut  = slots[i].digitalOut;

                auto tx = plants[i].step(rx, dtSec);
                slots[i].statusword    = tx.statusword;
                slots[i].errorCode     = tx.errorCode;
                slots[i].actualPos     = tx.actualPos;
                slots[i].actualVel     = tx.actualVel;
                slots[i].actualTorque  = tx.actualTorque;
                slots[i].modeDisp      = tx.modeDisp;
                slots[i].digitalInputs = tx.digitalInputs;
                wkc = cast(ushort)(wkc + 3U); // +1 read +2 write in LRW
            }
            txBuf[26 + dataBytes]     = cast(ubyte)(wkc & 0xFFU);
            txBuf[26 + dataBytes + 1] = cast(ubyte)((wkc >> 8) & 0xFFU);
            responder.sendFrameNogc(txBuf[0 .. cast(size_t)n]);
            processed++;
        }
        return processed;
    }
}

static assert(__traits(compiles, () nothrow @nogc {
    EthercatMasterBus bus;
    bus.initialize("ECAT", 2, 1000, 250);
    bus.stepCycleNogc(null, 1_000_000UL, 0.5);
    ubyte[128] bad = 0xAA;
    EcatAxisLogicalSlot[2] outSlots;
    ushort wkc;
    cast(void)ecatParseLrwFrameNogc(bad[], 1, outSlots[], wkc);
}));
