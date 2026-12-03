module transports.powerlink;

import core.stdc.string : memcpy, memset;
import mech.abi.shm : MechShmLayout;
import mech.abi.motion : MOTION_MAX_AXES, MOTION_BUS_EPL;
import core.cia402;
import core.raw_link;
import core.shm_bridge;

// ============================================================================
// Ethernet POWERLINK Managing Node (EPSG DS 301 v1.3 / CiA DS-402)
// EtherType 0x88AB | MN Node ID = 240 (0xF0) | CN Node IDs = 1..239
// Designed specifically for daisy-chained Baldor/ABB MicroFlex e100 drives
// whose E1/E2 ports use an internal 500 ns repeating hub (strictly sequential
// PReq[i] -> PRes[i] polling before issuing PReq[i+1]).
// ============================================================================

enum ushort ETHERTYPE_POWERLINK = 0x88AB;
enum ubyte  EPL_NODE_MN         = 240; // 0xF0 Managing Node
enum ubyte  EPL_NODE_BROADCAST  = 255; // 0xFF

// EPSG DS 301 Message Types (bit 7 = 0)
enum ubyte EPL_MSG_SOC  = 0x01;
enum ubyte EPL_MSG_PREQ = 0x03;
enum ubyte EPL_MSG_PRES = 0x04;
enum ubyte EPL_MSG_SOA  = 0x05;
enum ubyte EPL_MSG_ASND = 0x06;

// EPSG DS 301 Standard Layer-2 Multicast Addresses (represented as byte arrays)
static immutable ubyte[6] EPL_MC_SOC  = [0x01, 0x11, 0x1E, 0x00, 0x00, 0x01];
static immutable ubyte[6] EPL_MC_SOA  = [0x01, 0x11, 0x1E, 0x00, 0x00, 0x02];
static immutable ubyte[6] EPL_MC_PRES = [0x01, 0x11, 0x1E, 0x00, 0x00, 0x03];
static immutable ubyte[6] EPL_MC_ASND = [0x01, 0x11, 0x1E, 0x00, 0x00, 0x04];

// EPSG DS 301 CN NMT States
enum ubyte EPL_NMT_CS_NOT_ACTIVE        = 0x00;
enum ubyte EPL_NMT_CS_PRE_OPERATIONAL_1 = 0x1D;
enum ubyte EPL_NMT_CS_STOPPED           = 0x4D;
enum ubyte EPL_NMT_CS_PRE_OPERATIONAL_2 = 0x5D;
enum ubyte EPL_NMT_CS_READY_TO_OPERATE  = 0x6D;
enum ubyte EPL_NMT_CS_OPERATIONAL       = 0xFD;
enum ubyte EPL_NMT_MS_OPERATIONAL       = 0xFD;

// EPSG DS 301 SoA RequestedServiceID & ASnd ServiceID
enum ubyte EPL_SVC_NONE          = 0x00;
enum ubyte EPL_SVC_IDENT         = 0x01; // IdentRequest / IdentResponse
enum ubyte EPL_SVC_STATUS        = 0x02; // StatusRequest / StatusResponse
enum ubyte EPL_SVC_NMT_INVITE    = 0x03;
enum ubyte EPL_SVC_NMT_COMMAND   = 0x04; // ASnd NMTCommandService
enum ubyte EPL_SVC_SDO           = 0x05; // ASnd SDO / UnspecifiedInvite

// EPSG DS 301 NMT Command IDs (ASnd NMTCommandService)
enum ubyte EPL_NMT_CMD_START_NODE         = 0x21;
enum ubyte EPL_NMT_CMD_STOP_NODE          = 0x22;
enum ubyte EPL_NMT_CMD_ENTER_PRE_OP_2     = 0x23;
enum ubyte EPL_NMT_CMD_ENABLE_READY_OP    = 0x24;
enum ubyte EPL_NMT_CMD_RESET_NODE         = 0x28;
enum ubyte EPL_NMT_CMD_RESET_COMM         = 0x29;

// Expedited SDO Command IDs over ASnd
enum ubyte EPL_SDO_CMD_WRITE_BY_INDEX = 0x01;
enum ubyte EPL_SDO_CMD_READ_BY_INDEX  = 0x02;
enum ubyte EPL_SDO_FLAG_RESPONSE      = 0x40;
enum ubyte EPL_SDO_FLAG_ABORT         = 0x80;

enum ubyte EPL_PDO_FLAG_RD = 0x01; // Ready bit in PReq/PRes flags

align(1) struct EplFramePrefix {
    align(1):
    ubyte[6] dstMac;
    ubyte[6] srcMac;
    ushort   etherTypeBe; // 0xAB88 on LE
    ubyte    msgType;
    ubyte    dstNode;
    ubyte    srcNode;
}
static assert(EplFramePrefix.sizeof == 17);

align(1) struct EplSocPayload {
    align(1):
    ubyte rsv0;
    ubyte flags; // bit 7 = MC, bit 6 = PS
    uint  netTimeSecLe;
    uint  netTimeNsecLe;
    ulong relTimeUsLe;
}
static assert(EplSocPayload.sizeof == 18);

align(1) struct EplPreqHeader {
    align(1):
    ubyte  rsv0;
    ubyte  flags; // bit 0 = RD
    ubyte  pdoVersion;
    ubyte  rsv1;
    ushort sizeLe;
}
static assert(EplPreqHeader.sizeof == 6);

align(1) struct EplPresHeader {
    align(1):
    ubyte  nmtStatus;
    ubyte  flags; // bit 0 = RD, bits 1..3 = RS
    ubyte  pdoVersion;
    ubyte  rsv1;
    ushort sizeLe;
}
static assert(EplPresHeader.sizeof == 6);

align(1) struct EplSoaPayload {
    align(1):
    ubyte nmtStatus;        // 0xFD = NMT_MS_OPERATIONAL
    ubyte flags;
    ubyte reqServiceId;     // EPL_SVC_*
    ubyte reqServiceTarget; // CN Node ID 1..239 or 0
    ubyte eplVersion;       // 0x20 = v2.0
}
static assert(EplSoaPayload.sizeof == 5);

align(1) struct EplCia402RxPdo {
    align(1):
    ushort controlword;  // 0x6040
    byte   modeOfOp;     // 0x6060
    ubyte  pad0;
    int    targetPos;    // 0x607A
    int    targetVel;    // 0x60FF
    uint   profileVel;   // 0x6081
    uint   accel;        // 0x6083
    uint   decel;        // 0x6084
    uint   digitalOut;   // 0x60FE
}
static assert(EplCia402RxPdo.sizeof == 28);

align(1) struct EplCia402TxPdo {
    align(1):
    ushort statusword;    // 0x6041
    ushort errorCode;     // 0x603F
    int    actualPos;     // 0x6064
    int    actualVel;     // 0x606C
    short  actualTorque;  // 0x6077
    byte   modeDisp;      // 0x6061
    ubyte  pad0;
    uint   digitalInputs; // 0x60FD
}
static assert(EplCia402TxPdo.sizeof == 20);

align(1) struct EplAsndIdentResponse {
    align(1):
    ubyte  serviceId; // 0x01
    ubyte  flag1;
    ubyte  flag2;
    ubyte  nmtStatus;
    ubyte  eplVersion;
    ubyte  rsv0;
    uint   featureFlagsLe;
    ushort mtuLe;
    ushort pollInSizeLe;
    ushort pollOutSizeLe;
    uint   responseTimeNsLe;
    ushort rsv1;
    uint   deviceTypeLe;   // 0x00020192 = CiA 402 Servo Drive
    uint   vendorIdLe;     // ABB / Baldor MicroFlex e100
    uint   productCodeLe;
    uint   revisionNoLe;
    uint   serialNoLe;
}
static assert(EplAsndIdentResponse.sizeof == 42);

align(1) struct EplAsndStatusResponse {
    align(1):
    ubyte    serviceId; // 0x02
    ubyte    flag1;
    ubyte    flag2;
    ubyte    nmtStatus;
    ubyte[2] rsv0;
    ulong    staticErrorLe;
}
static assert(EplAsndStatusResponse.sizeof == 14);

align(1) struct EplAsndNmtCommand {
    align(1):
    ubyte    serviceId;    // 0x04
    ubyte    nmtCmdId;     // EPL_NMT_CMD_*
    ubyte    nmtCmdTarget; // CN Node ID or 0xFF
    ubyte[5] cmdData;
}
static assert(EplAsndNmtCommand.sizeof == 8);

align(1) struct EplAsndExpeditedSdo {
    align(1):
    ubyte  serviceId;   // 0x05
    ubyte  recvSeqNo;
    ubyte  sendSeqNo;
    ubyte  rsvSeq;
    ubyte  transId;
    ubyte  sdoFlags;    // 0x00 req, EPL_SDO_FLAG_RESPONSE, EPL_SDO_FLAG_ABORT
    ubyte  sdoCmdId;    // EPL_SDO_CMD_WRITE_BY_INDEX / READ_BY_INDEX
    ubyte  rsvCmd;
    ushort segSizeLe;   // 4 bytes expedited
    ushort indexLe;
    ubyte  subIndex;
    ubyte  dataBytes;   // 1..4
    uint   valueLe;
}
static assert(EplAsndExpeditedSdo.sizeof == 18);

private ushort bswap16Epl(ushort v) nothrow @nogc pure {
    return cast(ushort)((v >> 8) | (v << 8));
}

private size_t padMinEthFrame(ubyte[] buf, size_t rawLen) nothrow @nogc pure {
    const size_t wireLen = rawLen < 60 ? 60 : rawLen;
    if (wireLen > rawLen) {
        memset(buf.ptr + rawLen, 0, wireLen - rawLen);
    }
    return wireLen;
}

/// Build an EPL `SoC` (`0x01`) multicast frame.
size_t eplBuildSocFrameNogc(ubyte[] outBuf, const ref ubyte[6] srcMac, ulong relTimeUs, ulong nowNs) nothrow @nogc pure {
    enum size_t RAW = EplFramePrefix.sizeof + EplSocPayload.sizeof;
    if (outBuf.length < 60) return 0;
    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = EPL_MC_SOC;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_SOC;
    pfx.dstNode     = EPL_NODE_BROADCAST;
    pfx.srcNode     = EPL_NODE_MN;

    auto pl = cast(EplSocPayload*)(outBuf.ptr + EplFramePrefix.sizeof);
    pl.rsv0          = 0;
    pl.flags         = 0;
    pl.netTimeSecLe  = cast(uint)(nowNs / 1_000_000_000UL);
    pl.netTimeNsecLe = cast(uint)(nowNs % 1_000_000_000UL);
    pl.relTimeUsLe   = relTimeUs;
    return padMinEthFrame(outBuf, RAW);
}

/// Build an EPL `PReq` (`0x03`) frame targeting `cnNodeId` (`1..239`).
size_t eplBuildPreqFrameNogc(
    ubyte[] outBuf,
    const ref ubyte[6] dstMac,
    const ref ubyte[6] srcMac,
    ubyte cnNodeId,
    bool rdReady,
    const ref EplCia402RxPdo rxPdo
) nothrow @nogc pure {
    enum size_t RAW = EplFramePrefix.sizeof + EplPreqHeader.sizeof + EplCia402RxPdo.sizeof;
    if (outBuf.length < 60 || cnNodeId == 0 || cnNodeId >= EPL_NODE_MN) return 0;
    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = dstMac;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_PREQ;
    pfx.dstNode     = cnNodeId;
    pfx.srcNode     = EPL_NODE_MN;

    auto hdr = cast(EplPreqHeader*)(outBuf.ptr + EplFramePrefix.sizeof);
    hdr.rsv0       = 0;
    hdr.flags      = rdReady ? EPL_PDO_FLAG_RD : 0;
    hdr.pdoVersion = 1;
    hdr.rsv1       = 0;
    hdr.sizeLe     = cast(ushort)EplCia402RxPdo.sizeof;

    memcpy(outBuf.ptr + EplFramePrefix.sizeof + EplPreqHeader.sizeof, &rxPdo, EplCia402RxPdo.sizeof);
    return padMinEthFrame(outBuf, RAW);
}

/// Build an EPL `SoA` (`0x05`) multicast frame inviting `targetNode` for `reqServiceId`.
size_t eplBuildSoaFrameNogc(
    ubyte[] outBuf,
    const ref ubyte[6] srcMac,
    ubyte reqServiceId,
    ubyte targetNode
) nothrow @nogc pure {
    enum size_t RAW = EplFramePrefix.sizeof + EplSoaPayload.sizeof;
    if (outBuf.length < 60) return 0;
    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = EPL_MC_SOA;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_SOA;
    pfx.dstNode     = EPL_NODE_BROADCAST;
    pfx.srcNode     = EPL_NODE_MN;

    auto soa = cast(EplSoaPayload*)(outBuf.ptr + EplFramePrefix.sizeof);
    soa.nmtStatus        = EPL_NMT_MS_OPERATIONAL;
    soa.flags            = 0;
    soa.reqServiceId     = reqServiceId;
    soa.reqServiceTarget = targetNode;
    soa.eplVersion       = 0x20;
    return padMinEthFrame(outBuf, RAW);
}

/// Build an `ASnd` (`0x06`) `NMTCommandService` frame (`NMTStartNode`, `NMTEnterPreOperational2`, etc.).
size_t eplBuildAsndNmtCmdNogc(
    ubyte[] outBuf,
    const ref ubyte[6] srcMac,
    ubyte cnNodeId,
    ubyte nmtCmdId
) nothrow @nogc pure {
    enum size_t RAW = EplFramePrefix.sizeof + EplAsndNmtCommand.sizeof;
    if (outBuf.length < 60) return 0;
    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = EPL_MC_ASND;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_ASND;
    pfx.dstNode     = cnNodeId;
    pfx.srcNode     = EPL_NODE_MN;

    auto cmd = cast(EplAsndNmtCommand*)(outBuf.ptr + EplFramePrefix.sizeof);
    memset(cmd, 0, EplAsndNmtCommand.sizeof);
    cmd.serviceId    = EPL_SVC_NMT_COMMAND;
    cmd.nmtCmdId     = nmtCmdId;
    cmd.nmtCmdTarget = cnNodeId;
    return padMinEthFrame(outBuf, RAW);
}

/// Build an `ASnd` (`0x06`) Expedited SDO read/write request or response frame.
size_t eplBuildAsndSdoFrameNogc(
    ubyte[] outBuf,
    const ref ubyte[6] dstMac,
    const ref ubyte[6] srcMac,
    ubyte dstNode,
    ubyte srcNode,
    ubyte transId,
    ubyte sdoFlags,
    ubyte sdoCmdId,
    ushort index,
    ubyte subIndex,
    ubyte dataBytes,
    uint value
) nothrow @nogc pure {
    enum size_t RAW = EplFramePrefix.sizeof + EplAsndExpeditedSdo.sizeof;
    if (outBuf.length < 60 || dataBytes == 0 || dataBytes > 4) return 0;
    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = dstMac;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_ASND;
    pfx.dstNode     = dstNode;
    pfx.srcNode     = srcNode;

    auto sdo = cast(EplAsndExpeditedSdo*)(outBuf.ptr + EplFramePrefix.sizeof);
    memset(sdo, 0, EplAsndExpeditedSdo.sizeof);
    sdo.serviceId = EPL_SVC_SDO;
    sdo.recvSeqNo = 1;
    sdo.sendSeqNo = 1;
    sdo.transId   = transId;
    sdo.sdoFlags  = sdoFlags;
    sdo.sdoCmdId  = sdoCmdId;
    sdo.segSizeLe = 4;
    sdo.indexLe   = index;
    sdo.subIndex  = subIndex;
    sdo.dataBytes = dataBytes;
    sdo.valueLe   = value;
    return padMinEthFrame(outBuf, RAW);
}

struct ParsedEplFrame {
    ubyte    msgType;
    ubyte    dstNode;
    ubyte    srcNode;
    ubyte[6] srcMac;
    // PRes fields
    ubyte          presNmtStatus;
    ubyte          presFlags;
    bool           hasTxPdo;
    EplCia402TxPdo txPdo;
    // ASnd fields
    ubyte                asndServiceId;
    EplAsndIdentResponse identResp;
    EplAsndStatusResponse statusResp;
    EplAsndExpeditedSdo  sdo;
}

/// Strictly bounds-checked `@nogc nothrow` parser for inbound `0x88AB` EPL frames (`PRes` & `ASnd`, fuzz-hardened).
bool eplParseInboundFrameNogc(const(ubyte)[] frame, out ParsedEplFrame parsed) nothrow @nogc pure {
    parsed = ParsedEplFrame.init;
    if (frame.length < EplFramePrefix.sizeof || frame.length > 1522) return false;

    const auto pfx = cast(const(EplFramePrefix)*)frame.ptr;
    if (pfx.etherTypeBe != bswap16Epl(ETHERTYPE_POWERLINK)) return false;
    if ((pfx.msgType & 0x80U) != 0) return false; // Bit 7 reserved == 0 in DS 301
    if (pfx.srcNode == 0 || pfx.srcNode >= EPL_NODE_BROADCAST) return false;

    parsed.msgType = pfx.msgType;
    parsed.dstNode = pfx.dstNode;
    parsed.srcNode = pfx.srcNode;
    parsed.srcMac  = pfx.srcMac;

    const size_t plOff = EplFramePrefix.sizeof;
    const size_t plRem = frame.length - plOff;

    if (pfx.msgType == EPL_MSG_PRES) {
        if (plRem < EplPresHeader.sizeof) return false;
        const auto hdr = cast(const(EplPresHeader)*)(frame.ptr + plOff);
        const size_t pdoSize = hdr.sizeLe;
        if (EplPresHeader.sizeof + pdoSize > plRem) return false;
        parsed.presNmtStatus = hdr.nmtStatus;
        parsed.presFlags     = hdr.flags;
        if (pdoSize >= EplCia402TxPdo.sizeof) {
            memcpy(&parsed.txPdo, frame.ptr + plOff + EplPresHeader.sizeof, EplCia402TxPdo.sizeof);
            parsed.hasTxPdo = true;
        }
        return true;
    } else if (pfx.msgType == EPL_MSG_ASND) {
        if (plRem < 4) return false;
        const ubyte svc = frame[plOff];
        parsed.asndServiceId = svc;
        if (svc == EPL_SVC_IDENT) {
            if (plRem < EplAsndIdentResponse.sizeof) return false;
            memcpy(&parsed.identResp, frame.ptr + plOff, EplAsndIdentResponse.sizeof);
            return true;
        } else if (svc == EPL_SVC_STATUS) {
            if (plRem < EplAsndStatusResponse.sizeof) return false;
            memcpy(&parsed.statusResp, frame.ptr + plOff, EplAsndStatusResponse.sizeof);
            return true;
        } else if (svc == EPL_SVC_SDO) {
            if (plRem < EplAsndExpeditedSdo.sizeof) return false;
            memcpy(&parsed.sdo, frame.ptr + plOff, EplAsndExpeditedSdo.sizeof);
            if (parsed.sdo.dataBytes == 0 || parsed.sdo.dataBytes > 4) return false;
            return true;
        }
        return false;
    }
    return false;
}

/// Asynchronous per-CN NMT boot state (progresses 1 non-blocking step per cycle without stalling operational CNs).
enum EplCnBootStage : ubyte {
    NotActive       = 0, // Awaiting IdentResponse via SoA IdentRequest
    PreOp1          = 1, // Identified; issue ASnd NMTEnterPreOperational2 (0x23)
    PreOp2SdoCycle  = 2, // Write 0x1006 cycle time via expedited SDO over ASnd
    WaitSdoAck      = 3, // Invite CN via SoA UnspecifiedInvite to collect SDO response
    EnableReadyOp   = 4, // Issue ASnd NMTEnableReadyToOperate (0x24)
    WaitReadyToOp   = 5, // Poll PReq/PRes until CN reports NMT_CS_READY_TO_OPERATE (0x6D), then issue NMTStartNode (0x21)
    Operational     = 6  // Cyclic 1 kHz PReq/PRes active; background StatusRequest health checks
}

struct EplControlledNode {
    ubyte           nodeId         = 1;
    ubyte[6]        unicastMac     = EPL_MC_ASND;
    bool            macKnown       = false;
    EplCnBootStage  bootStage      = EplCnBootStage.NotActive;
    ubyte           nmtState       = EPL_NMT_CS_NOT_ACTIVE;
    bool            online         = false;
    bool            everOperational = false;
    uint            missedPres     = 0;
    uint            asyncRetryTicks = 0;
    ubyte           sdoTransId     = 1;
    uint            vendorId       = 0;
    uint            productCode    = 0;
    ushort          latchedFault   = 0;
    Cia402Sequencer seq;
    Cia402WireIn    lastFb;
    uint            lastDout       = 0;
}

/// `@nogc nothrow` Ethernet POWERLINK Managing Node (`Node ID 240` / `0xF0`).
struct PowerlinkManagingNode {
    RawPacketLink link;
    ShmBusBridge  bridge;
    uint          cnCount        = 0;
    uint          cycleUs        = 1_000;
    uint          presTimeoutUs  = 35;  // Hub-safe sequential per-CN PRes window
    uint          maxMissedPres  = 3;   // Latch 0xFF38 after 3 missed PRes frames
    uint          rrAsyncCursor  = 0;
    ulong         cycleSeq       = 0;
    ulong         relTimeUs      = 0;
    double        dtSec          = 0.001;

    EplControlledNode[MOTION_MAX_AXES] cns;
    ubyte[1536] txBuf = 0;
    ubyte[1536] rxBuf = 0;

    void initialize(
        const(char)[] busId,
        const(ubyte)[] nodeIds,
        uint cycleUsIn = 1_000,
        uint presTimeoutUsIn = 35,
        uint maxMissedIn = 3,
        uint leaseMs = 250
    ) nothrow @nogc {
        cnCount       = nodeIds.length <= MOTION_MAX_AXES ? cast(uint)nodeIds.length : cast(uint)MOTION_MAX_AXES;
        cycleUs       = cycleUsIn >= 200 ? cycleUsIn : 1_000U;
        presTimeoutUs = presTimeoutUsIn >= 5 ? presTimeoutUsIn : 35U;
        maxMissedPres = maxMissedIn >= 1 ? maxMissedIn : 3U;
        dtSec         = cast(double)cycleUs / 1_000_000.0;
        rrAsyncCursor = 0;
        cycleSeq      = 0;
        relTimeUs     = 0;

        bridge.configure(busId.length > 0 ? busId : MOTION_BUS_EPL, cnCount, leaseMs);
        for (uint i = 0; i < cnCount; ++i) {
            cns[i]        = EplControlledNode.init;
            cns[i].nodeId = (nodeIds[i] >= 1 && nodeIds[i] < EPL_NODE_MN) ? nodeIds[i] : cast(ubyte)(i + 1);
        }
    }

    /// Join all 4 standard EPSG DS 301 Layer-2 multicast MAC groups (`01-11-1E-00-00-01..04`).
    bool joinPowerlinkMulticastGroupsNogc() nothrow @nogc {
        if (!link.isOpen()) return false;
        bool ok = true;
        ok = link.addMulticastGroupNogc(EPL_MC_SOC)  && ok;
        ok = link.addMulticastGroupNogc(EPL_MC_SOA)  && ok;
        ok = link.addMulticastGroupNogc(EPL_MC_PRES) && ok;
        ok = link.addMulticastGroupNogc(EPL_MC_ASND) && ok;
        return ok;
    }

    private void handleInboundAsndNogc(const ref ParsedEplFrame pf) nothrow @nogc {
        for (uint i = 0; i < cnCount; ++i) {
            if (cns[i].nodeId != pf.srcNode) continue;
            cns[i].unicastMac = pf.srcMac;
            cns[i].macKnown   = true;

            if (pf.asndServiceId == EPL_SVC_IDENT) {
                cns[i].nmtState    = pf.identResp.nmtStatus;
                cns[i].vendorId    = pf.identResp.vendorIdLe;
                cns[i].productCode = pf.identResp.productCodeLe;
                if (cns[i].bootStage == EplCnBootStage.NotActive) {
                    cns[i].bootStage       = EplCnBootStage.PreOp1;
                    cns[i].asyncRetryTicks = 0;
                }
            } else if (pf.asndServiceId == EPL_SVC_STATUS) {
                cns[i].nmtState = pf.statusResp.nmtStatus;
            } else if (pf.asndServiceId == EPL_SVC_SDO) {
                if ((pf.sdo.sdoFlags & EPL_SDO_FLAG_RESPONSE) != 0 &&
                    (pf.sdo.sdoFlags & EPL_SDO_FLAG_ABORT) == 0 &&
                    cns[i].bootStage == EplCnBootStage.WaitSdoAck) {
                    cns[i].bootStage       = EplCnBootStage.EnableReadyOp;
                    cns[i].asyncRetryTicks = 0;
                }
            }
            break;
        }
    }

    private void drainAsyncFramesNonBlockingNogc() nothrow @nogc {
        if (!link.isOpen()) return;
        for (uint drain = 0; drain < 16U; ++drain) {
            const ptrdiff_t rn = link.recvFrameNonBlockingNogc(rxBuf[]);
            if (rn <= 0) break;
            ParsedEplFrame pf;
            if (eplParseInboundFrameNogc(rxBuf[0 .. cast(size_t)rn], pf) && pf.msgType == EPL_MSG_ASND) {
                handleInboundAsndNogc(pf);
            }
        }
    }

    /// Execute one deterministic 1 kHz EPL cycle enforcing the MicroFlex e100 sequential hub collision rule:
    /// `SoC` -> for each active CN: `PReq[i]` then wait `<= pres_timeout_us` for `PRes[i]` -> `SoA` + round-robin `ASnd`.
    void stepCycleNogc(MechShmLayout* shm, ulong nowNs, double jitterUs = 0.0) nothrow @nogc {
        cycleSeq++;
        relTimeUs += cycleUs;
        if (shm !is null) {
            ensureBusSlotsBoundNogc(shm, bridge, nowNs);
        }

        // Drain any ASnd replies delivered at the tail of the previous cycle's asynchronous phase
        drainAsyncFramesNonBlockingNogc();

        const bool simActive = isStudioSimModeActiveNogc(shm);
        const bool hbExpired = isStudioHeartbeatExpiredNogc(shm, bridge, nowNs);
        if (hbExpired && !bridge.leaseTripped) {
            bridge.leaseTripped = true;
            bridge.bumpDisarmGen();
            for (uint i = 0; i < cnCount; ++i) {
                cns[i].seq.resetOnBusLoss();
                if (shm !is null) disarmAxisCommandsInShmNogc(shm, bridge.axes[i], nowNs);
            }
            g_motion_diag_ring.enqueueNogc(DIAG_SEV_WARN, FAULT_EPL_PRES_TIMEOUT,
                bridge.busSlice(), EPL_NODE_MN, "Studio engine_heartbeat_ns expired; disarmed EPL CNs");
        } else if (!hbExpired && bridge.leaseTripped) {
            bridge.leaseTripped = false;
        }

        // 1. Isochronous Phase Start: Multicast SoC (0x01)
        if (link.isOpen()) {
            const size_t socLen = eplBuildSocFrameNogc(txBuf[], link.localMac, relTimeUs, nowNs);
            if (socLen > 0) link.sendFrameNogc(txBuf[0 .. socLen]);
        }

        // 2. Sequential Isochronous Polling (HUB COLLISION RULE):
        //    Never transmit PReq[i+1] until PRes[i] is received or pres_timeout_us expires!
        uint onlineCount = 0U;
        uint presValidCount = 0U;

        for (uint i = 0; i < cnCount; ++i) {
            auto cn = &cns[i];
            const bool pollIsochronous = (cn.bootStage == EplCnBootStage.EnableReadyOp ||
                                          cn.bootStage == EplCnBootStage.WaitReadyToOp ||
                                          cn.bootStage == EplCnBootStage.Operational);
            if (!pollIsochronous || !link.isOpen()) {
                writeAxisFeedbackNogc(shm, bridge, i, false, cn.lastFb, 0U, cn.latchedFault, nowNs);
                continue;
            }

            EplCia402RxPdo rxPdo;
            memset(&rxPdo, 0, rxPdo.sizeof);
            const bool isOp = (cn.bootStage == EplCnBootStage.Operational);

            if (!isOp || simActive || hbExpired || shm is null) {
                rxPdo.controlword = 0x0000;
                rxPdo.targetPos   = cn.lastFb.actualPos;
                cn.lastDout       = 0;
            } else {
                auto cmd = readAxisCommandSnapshotNogc(shm, bridge.axes[i]);
                if (cmd.faultReset) cn.latchedFault = 0;
                auto wOut = cn.seq.step(cmd, cn.lastFb, dtSec);
                rxPdo.controlword = wOut.controlword;
                rxPdo.modeOfOp    = wOut.modeOfOp;
                rxPdo.targetPos   = wOut.targetPos;
                rxPdo.targetVel   = wOut.targetVel;
                rxPdo.profileVel  = wOut.profileVel;
                rxPdo.accel       = wOut.accel;
                rxPdo.decel       = wOut.decel;
                rxPdo.digitalOut  = wOut.digitalOut;
                cn.lastDout       = wOut.digitalOut;
            }

            const ubyte[6] dstMac = cn.macKnown ? cn.unicastMac : EPL_MC_ASND;
            const size_t preqLen = eplBuildPreqFrameNogc(txBuf[], dstMac, link.localMac, cn.nodeId, isOp, rxPdo);
            bool gotPres = false;

            if (preqLen > 0 && link.sendFrameNogc(txBuf[0 .. preqLen])) {
                const ulong deadlineNs = monotonicNs() + cast(ulong)presTimeoutUs * 1_000UL;
                for (;;) {
                    const ptrdiff_t rn = link.recvFrameTimeoutNogc(rxBuf[], presTimeoutUs);
                    if (rn <= 0) break;
                    ParsedEplFrame pf;
                    if (eplParseInboundFrameNogc(rxBuf[0 .. cast(size_t)rn], pf)) {
                        if (pf.msgType == EPL_MSG_PRES && pf.srcNode == cn.nodeId) {
                            cn.unicastMac = pf.srcMac;
                            cn.macKnown   = true;
                            cn.nmtState   = pf.presNmtStatus;
                            cn.missedPres = 0;
                            gotPres       = true;
                            presValidCount++;

                            if (pf.hasTxPdo && (pf.presNmtStatus == EPL_NMT_CS_OPERATIONAL ||
                                                pf.presNmtStatus == EPL_NMT_CS_READY_TO_OPERATE)) {
                                cn.lastFb.statusword    = pf.txPdo.statusword;
                                cn.lastFb.errorCode     = pf.txPdo.errorCode;
                                cn.lastFb.actualPos     = pf.txPdo.actualPos;
                                cn.lastFb.actualVel     = pf.txPdo.actualVel;
                                cn.lastFb.actualTorque  = pf.txPdo.actualTorque;
                                cn.lastFb.modeDisp      = pf.txPdo.modeDisp;
                                cn.lastFb.digitalInputs = pf.txPdo.digitalInputs;
                            }
                            if (pf.presNmtStatus == EPL_NMT_CS_OPERATIONAL) {
                                if (!cn.online) {
                                    cn.online          = true;
                                    cn.everOperational = true;
                                    cn.latchedFault    = 0;
                                    bridge.bumpAxisBootGen(i);
                                }
                                cn.bootStage = EplCnBootStage.Operational;
                            }
                            break;
                        } else if (pf.msgType == EPL_MSG_ASND) {
                            handleInboundAsndNogc(pf);
                        }
                    }
                    if (monotonicNs() >= deadlineNs) break;
                }
            }

            if (!gotPres) {
                cn.missedPres++;
                if (cn.missedPres >= maxMissedPres) {
                    const bool wasUp = cn.online || cn.everOperational;
                    cn.online          = false;
                    cn.nmtState        = EPL_NMT_CS_NOT_ACTIVE;
                    cn.bootStage       = EplCnBootStage.NotActive;
                    cn.asyncRetryTicks = 0;
                    cn.seq.resetOnBusLoss();
                    cn.latchedFault    = FAULT_EPL_PRES_TIMEOUT; // 0xFF38
                    if (wasUp) {
                        cn.everOperational = false;
                        bridge.bumpAxisBootGen(i);
                        bridge.bumpDisarmGen();
                        g_motion_diag_ring.enqueueNogc(DIAG_SEV_ERROR, FAULT_EPL_PRES_TIMEOUT,
                            bridge.busSlice(), cn.nodeId, "EPL CN missed >= max_missed_pres PRes frames; latched 0xFF38");
                    }
                }
            }

            if (cn.online) {
                onlineCount++;
                const ushort errOvr = cn.seq.handshakeFaultCode != 0 ? cn.seq.handshakeFaultCode : cn.latchedFault;
                writeAxisFeedbackNogc(shm, bridge, i, !hbExpired, cn.lastFb, cn.lastDout, errOvr, nowNs);
            } else {
                writeAxisFeedbackNogc(shm, bridge, i, false, cn.lastFb, 0U, cn.latchedFault, nowNs);
            }
        }

        // 3. Asynchronous Phase: Multicast SoA (0x05) + 1 non-blocking ASnd boot/SDO step (round-robin)
        if (link.isOpen() && cnCount > 0) {
            const uint idx = rrAsyncCursor % cnCount;
            rrAsyncCursor++;
            auto cn = &cns[idx];

            ubyte inviteSvc    = EPL_SVC_NONE;
            ubyte inviteTarget = 0;
            bool  sendNmtCmd   = false;
            ubyte nmtCmdToSend = 0;
            bool  sendCycleSdo = false;

            final switch (cn.bootStage) {
                case EplCnBootStage.NotActive:
                    inviteSvc    = EPL_SVC_IDENT;
                    inviteTarget = cn.nodeId;
                    break;
                case EplCnBootStage.PreOp1:
                    sendNmtCmd       = true;
                    nmtCmdToSend     = EPL_NMT_CMD_ENTER_PRE_OP_2;
                    cn.bootStage     = EplCnBootStage.PreOp2SdoCycle;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.PreOp2SdoCycle:
                    sendCycleSdo       = true;
                    cn.bootStage       = EplCnBootStage.WaitSdoAck;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.WaitSdoAck:
                    inviteSvc    = EPL_SVC_SDO;
                    inviteTarget = cn.nodeId;
                    cn.asyncRetryTicks++;
                    if (cn.asyncRetryTicks > 8U) {
                        cn.bootStage = EplCnBootStage.PreOp2SdoCycle;
                    }
                    break;
                case EplCnBootStage.EnableReadyOp:
                    sendNmtCmd         = true;
                    nmtCmdToSend       = EPL_NMT_CMD_ENABLE_READY_OP;
                    cn.bootStage       = EplCnBootStage.WaitReadyToOp;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.WaitReadyToOp:
                    if (cn.nmtState == EPL_NMT_CS_READY_TO_OPERATE) {
                        sendNmtCmd   = true;
                        nmtCmdToSend = EPL_NMT_CMD_START_NODE;
                    } else if (cn.nmtState == EPL_NMT_CS_OPERATIONAL) {
                        cn.bootStage = EplCnBootStage.Operational;
                    } else {
                        cn.asyncRetryTicks++;
                        if (cn.asyncRetryTicks > 10U) {
                            cn.bootStage = EplCnBootStage.EnableReadyOp;
                        }
                    }
                    break;
                case EplCnBootStage.Operational:
                    inviteSvc    = EPL_SVC_STATUS;
                    inviteTarget = cn.nodeId;
                    break;
            }

            const size_t soaLen = eplBuildSoaFrameNogc(txBuf[], link.localMac, inviteSvc, inviteTarget);
            if (soaLen > 0) link.sendFrameNogc(txBuf[0 .. soaLen]);

            if (sendNmtCmd) {
                const size_t cmdLen = eplBuildAsndNmtCmdNogc(txBuf[], link.localMac, cn.nodeId, nmtCmdToSend);
                if (cmdLen > 0) link.sendFrameNogc(txBuf[0 .. cmdLen]);
            } else if (sendCycleSdo) {
                const ubyte[6] dstMac = cn.macKnown ? cn.unicastMac : EPL_MC_ASND;
                cn.sdoTransId++;
                // Write Object 0x1006:00 (NMT_CycleLen_U32) in microseconds via expedited SDO
                const size_t sdoLen = eplBuildAsndSdoFrameNogc(
                    txBuf[], dstMac, link.localMac, cn.nodeId, EPL_NODE_MN,
                    cn.sdoTransId, 0x00, EPL_SDO_CMD_WRITE_BY_INDEX, 0x1006, 0, 4, cycleUs);
                if (sdoLen > 0) link.sendFrameNogc(txBuf[0 .. sdoLen]);
            }
        }

        const bool allHealthy = (cnCount > 0 && onlineCount == cnCount);
        writeBusHealthNogc(shm, bridge, cast(long)cycleSeq, allHealthy, onlineCount, cnCount, presValidCount, jitterUs, nowNs);
    }
}

/// Simulated 4-CN Baldor/ABB MicroFlex e100 Daisy-Chained Repeating Hub over `socketpair` (`--selftest`).
/// Explicitly verifies the Hub Collision Rule: if the MN sends a second `PReq` before the previous
/// active CN's `PRes` was drained/emitted, `hubCollisions` increments!
struct SimMicroFlexE100Node {
    ubyte                nodeId        = 1;
    ubyte[6]             mac           = [0x02, 0xAB, 0xB0, 0x00, 0x01, 0x01];
    bool                 cablePlugged  = true;
    ubyte                nmtState      = EPL_NMT_CS_PRE_OPERATIONAL_1;
    uint                 configuredCycleUs = 0;
    bool                 pendingSdoAck = false;
    ubyte                pendingSdoTid = 0;
    ushort               pendingSdoIdx = 0;
    ubyte                pendingSdoSub = 0;
    SimCia402DrivePlant  plant;
}

struct SimPowerlinkHub {
    int   hubFd         = -1;
    uint  cnCount       = 0;
    ulong hubCollisions = 0;
    bool  awaitingPresDrain = false;
    SimMicroFlexE100Node[MOTION_MAX_AXES] nodes;
    ubyte[1536] rxBuf = 0;
    ubyte[1536] txBuf = 0;

    void initialize(int fd, const(ubyte)[] nodeIds) nothrow @nogc {
        hubFd         = fd;
        cnCount       = nodeIds.length <= MOTION_MAX_AXES ? cast(uint)nodeIds.length : cast(uint)MOTION_MAX_AXES;
        hubCollisions = 0;
        awaitingPresDrain = false;
        for (uint i = 0; i < cnCount; ++i) {
            nodes[i]              = SimMicroFlexE100Node.init;
            nodes[i].nodeId       = nodeIds[i];
            nodes[i].mac[5]       = nodeIds[i];
            nodes[i].cablePlugged = true;
            nodes[i].nmtState     = EPL_NMT_CS_PRE_OPERATIONAL_1;
            nodes[i].plant.digitalInputs = (1U << 2);
        }
    }

    void setCnCablePlugged(uint cnIdx, bool plugged) nothrow @nogc {
        if (cnIdx >= cnCount) return;
        nodes[cnIdx].cablePlugged = plugged;
        if (!plugged) {
            // Unplugged drive loses link & returns to PRE_OP_1 on physical reconnect
            nodes[cnIdx].nmtState = EPL_NMT_CS_PRE_OPERATIONAL_1;
            nodes[cnIdx].plant.actualVel    = 0;
            nodes[cnIdx].plant.actualTorque = 0;
            nodes[cnIdx].plant.statusword   = 0x0040;
        }
    }

    private int findNodeIdx(ubyte nodeId) const nothrow @nogc pure {
        for (uint i = 0; i < cnCount; ++i) {
            if (nodes[i].nodeId == nodeId) return cast(int)i;
        }
        return -1;
    }

    /// Process incoming MN frames (`SoC`, `PReq`, `SoA`, `ASnd`) on the simulated 500 ns repeating hub.
    uint pollAndRespondNogc(double dtSec = 0.001) nothrow @nogc {
        if (hubFd < 0) return 0U;
        RawPacketLink link;
        link.fd         = hubFd;
        link.isLoopback = true;

        uint handled = 0U;
        for (uint iter = 0; iter < 32U; ++iter) {
            const ptrdiff_t rn = link.recvFrameNonBlockingNogc(rxBuf[]);
            if (rn <= 0) break;
            if (rn < EplFramePrefix.sizeof) continue;

            const auto pfx = cast(const(EplFramePrefix)*)rxBuf.ptr;
            if (pfx.etherTypeBe != bswap16Epl(ETHERTYPE_POWERLINK)) continue;
            handled++;

            if (pfx.msgType == EPL_MSG_SOC) {
                awaitingPresDrain = false;
            } else if (pfx.msgType == EPL_MSG_PREQ) {
                const int idx = findNodeIdx(pfx.dstNode);
                if (idx < 0 || !nodes[idx].cablePlugged) continue;
                auto nd = &nodes[idx];
                if (nd.nmtState != EPL_NMT_CS_PRE_OPERATIONAL_2 &&
                    nd.nmtState != EPL_NMT_CS_READY_TO_OPERATE &&
                    nd.nmtState != EPL_NMT_CS_OPERATIONAL) {
                    continue;
                }

                if (cast(size_t)rn < EplFramePrefix.sizeof + EplPreqHeader.sizeof + EplCia402RxPdo.sizeof) continue;
                const auto preqHdr = cast(const(EplPreqHeader)*)(rxBuf.ptr + EplFramePrefix.sizeof);
                EplCia402RxPdo rxPdo;
                memcpy(&rxPdo, rxBuf.ptr + EplFramePrefix.sizeof + EplPreqHeader.sizeof, EplCia402RxPdo.sizeof);

                Cia402WireIn txIn = Cia402WireIn.init;
                if (nd.nmtState == EPL_NMT_CS_OPERATIONAL && (preqHdr.flags & EPL_PDO_FLAG_RD) != 0) {
                    Cia402WireOut wOut;
                    wOut.controlword = rxPdo.controlword;
                    wOut.modeOfOp    = rxPdo.modeOfOp;
                    wOut.targetPos   = rxPdo.targetPos;
                    wOut.targetVel   = rxPdo.targetVel;
                    wOut.profileVel  = rxPdo.profileVel;
                    wOut.accel       = rxPdo.accel;
                    wOut.decel       = rxPdo.decel;
                    wOut.digitalOut  = rxPdo.digitalOut;
                    txIn = nd.plant.step(wOut, dtSec);
                } else {
                    txIn.statusword    = nd.plant.statusword;
                    txIn.actualPos     = nd.plant.actualPos;
                    txIn.modeDisp      = nd.plant.modeDisp;
                    txIn.digitalInputs = nd.plant.digitalInputs;
                }

                // Hub collision check: if another PReq was already buffered in the hub socket right behind this one,
                // the MN violated sequential PReq[i] -> PRes[i] hub timing!
                ubyte[64] peekBuf = void;
                const auto nextQueued = recv(hubFd, peekBuf.ptr, peekBuf.length, MSG_DONTWAIT | 0x02 /* MSG_PEEK */);
                if (nextQueued >= cast(ptrdiff_t)EplFramePrefix.sizeof) {
                    const auto nextPfx = cast(const(EplFramePrefix)*)peekBuf.ptr;
                    if (nextPfx.etherTypeBe == bswap16Epl(ETHERTYPE_POWERLINK) && nextPfx.msgType == EPL_MSG_PREQ) {
                        hubCollisions++;
                    }
                }

                // Emit PRes (0x04) back onto the hub
                enum size_t PRES_RAW = EplFramePrefix.sizeof + EplPresHeader.sizeof + EplCia402TxPdo.sizeof;
                memset(txBuf.ptr, 0, 60);
                auto opfx = cast(EplFramePrefix*)txBuf.ptr;
                opfx.dstMac      = EPL_MC_PRES;
                opfx.srcMac      = nd.mac;
                opfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
                opfx.msgType     = EPL_MSG_PRES;
                opfx.dstNode     = EPL_NODE_BROADCAST;
                opfx.srcNode     = nd.nodeId;

                auto ohdr = cast(EplPresHeader*)(txBuf.ptr + EplFramePrefix.sizeof);
                ohdr.nmtStatus  = nd.nmtState;
                ohdr.flags      = nd.nmtState == EPL_NMT_CS_OPERATIONAL ? EPL_PDO_FLAG_RD : 0;
                ohdr.pdoVersion = 1;
                ohdr.sizeLe     = cast(ushort)EplCia402TxPdo.sizeof;

                EplCia402TxPdo txPdo;
                txPdo.statusword    = txIn.statusword;
                txPdo.errorCode     = txIn.errorCode;
                txPdo.actualPos     = txIn.actualPos;
                txPdo.actualVel     = txIn.actualVel;
                txPdo.actualTorque  = txIn.actualTorque;
                txPdo.modeDisp      = txIn.modeDisp;
                txPdo.pad0          = 0;
                txPdo.digitalInputs = txIn.digitalInputs;
                memcpy(txBuf.ptr + EplFramePrefix.sizeof + EplPresHeader.sizeof, &txPdo, EplCia402TxPdo.sizeof);

                const size_t wireLen = padMinEthFrame(txBuf[], PRES_RAW);
                link.sendFrameNogc(txBuf[0 .. wireLen]);
            } else if (pfx.msgType == EPL_MSG_SOA) {
                if (cast(size_t)rn < EplFramePrefix.sizeof + EplSoaPayload.sizeof) continue;
                const auto soa = cast(const(EplSoaPayload)*)(rxBuf.ptr + EplFramePrefix.sizeof);
                const int idx = findNodeIdx(soa.reqServiceTarget);
                if (idx < 0 || !nodes[idx].cablePlugged) continue;
                auto nd = &nodes[idx];

                if (soa.reqServiceId == EPL_SVC_IDENT) {
                    enum size_t ID_RAW = EplFramePrefix.sizeof + EplAsndIdentResponse.sizeof;
                    memset(txBuf.ptr, 0, 64);
                    auto opfx = cast(EplFramePrefix*)txBuf.ptr;
                    opfx.dstMac      = EPL_MC_ASND;
                    opfx.srcMac      = nd.mac;
                    opfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
                    opfx.msgType     = EPL_MSG_ASND;
                    opfx.dstNode     = EPL_NODE_MN;
                    opfx.srcNode     = nd.nodeId;

                    auto idr = cast(EplAsndIdentResponse*)(txBuf.ptr + EplFramePrefix.sizeof);
                    idr.serviceId        = EPL_SVC_IDENT;
                    idr.nmtStatus        = nd.nmtState;
                    idr.eplVersion       = 0x20;
                    idr.mtuLe            = 300;
                    idr.pollInSizeLe     = EplCia402RxPdo.sizeof;
                    idr.pollOutSizeLe    = EplCia402TxPdo.sizeof;
                    idr.responseTimeNsLe = 12_000; // 12 us MicroFlex e100 PRes turnaround
                    idr.deviceTypeLe     = 0x0002_0192U; // CiA 402
                    idr.vendorIdLe       = 0x0000_00B7U; // Baldor/ABB
                    idr.productCodeLe    = 0x0000_E100U; // MicroFlex e100
                    idr.revisionNoLe     = 0x0002_0001U;
                    idr.serialNoLe       = 0x1000_0000U + nd.nodeId;

                    const size_t wireLen = padMinEthFrame(txBuf[], ID_RAW);
                    link.sendFrameNogc(txBuf[0 .. wireLen]);
                } else if (soa.reqServiceId == EPL_SVC_STATUS) {
                    enum size_t ST_RAW = EplFramePrefix.sizeof + EplAsndStatusResponse.sizeof;
                    memset(txBuf.ptr, 0, 60);
                    auto opfx = cast(EplFramePrefix*)txBuf.ptr;
                    opfx.dstMac      = EPL_MC_ASND;
                    opfx.srcMac      = nd.mac;
                    opfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
                    opfx.msgType     = EPL_MSG_ASND;
                    opfx.dstNode     = EPL_NODE_MN;
                    opfx.srcNode     = nd.nodeId;

                    auto sr = cast(EplAsndStatusResponse*)(txBuf.ptr + EplFramePrefix.sizeof);
                    sr.serviceId = EPL_SVC_STATUS;
                    sr.nmtStatus = nd.nmtState;
                    const size_t wireLen = padMinEthFrame(txBuf[], ST_RAW);
                    link.sendFrameNogc(txBuf[0 .. wireLen]);
                } else if (soa.reqServiceId == EPL_SVC_SDO && nd.pendingSdoAck) {
                    nd.pendingSdoAck = false;
                    const size_t wireLen = eplBuildAsndSdoFrameNogc(
                        txBuf[], EPL_MC_ASND, nd.mac, EPL_NODE_MN, nd.nodeId,
                        nd.pendingSdoTid, EPL_SDO_FLAG_RESPONSE, EPL_SDO_CMD_WRITE_BY_INDEX,
                        nd.pendingSdoIdx, nd.pendingSdoSub, 4, nd.configuredCycleUs);
                    if (wireLen > 0) link.sendFrameNogc(txBuf[0 .. wireLen]);
                }
            } else if (pfx.msgType == EPL_MSG_ASND) {
                const size_t plOff = EplFramePrefix.sizeof;
                if (cast(size_t)rn < plOff + 4) continue;
                const ubyte svc = rxBuf[plOff];
                if (svc == EPL_SVC_NMT_COMMAND && cast(size_t)rn >= plOff + EplAsndNmtCommand.sizeof) {
                    const auto cmd = cast(const(EplAsndNmtCommand)*)(rxBuf.ptr + plOff);
                    for (uint i = 0; i < cnCount; ++i) {
                        if (!nodes[i].cablePlugged) continue;
                        if (cmd.nmtCmdTarget != EPL_NODE_BROADCAST && nodes[i].nodeId != cmd.nmtCmdTarget) continue;
                        if (cmd.nmtCmdId == EPL_NMT_CMD_ENTER_PRE_OP_2)       nodes[i].nmtState = EPL_NMT_CS_PRE_OPERATIONAL_2;
                        else if (cmd.nmtCmdId == EPL_NMT_CMD_ENABLE_READY_OP) nodes[i].nmtState = EPL_NMT_CS_READY_TO_OPERATE;
                        else if (cmd.nmtCmdId == EPL_NMT_CMD_START_NODE)      nodes[i].nmtState = EPL_NMT_CS_OPERATIONAL;
                        else if (cmd.nmtCmdId == EPL_NMT_CMD_STOP_NODE)       nodes[i].nmtState = EPL_NMT_CS_STOPPED;
                        else if (cmd.nmtCmdId == EPL_NMT_CMD_RESET_NODE ||
                                 cmd.nmtCmdId == EPL_NMT_CMD_RESET_COMM)      nodes[i].nmtState = EPL_NMT_CS_PRE_OPERATIONAL_1;
                    }
                } else if (svc == EPL_SVC_SDO && cast(size_t)rn >= plOff + EplAsndExpeditedSdo.sizeof) {
                    const int idx = findNodeIdx(pfx.dstNode);
                    if (idx >= 0 && nodes[idx].cablePlugged) {
                        const auto sdo = cast(const(EplAsndExpeditedSdo)*)(rxBuf.ptr + plOff);
                        if (sdo.sdoCmdId == EPL_SDO_CMD_WRITE_BY_INDEX && sdo.indexLe == 0x1006) {
                            nodes[idx].configuredCycleUs = sdo.valueLe;
                            nodes[idx].pendingSdoTid     = sdo.transId;
                            nodes[idx].pendingSdoIdx     = sdo.indexLe;
                            nodes[idx].pendingSdoSub     = sdo.subIndex;
                            nodes[idx].pendingSdoAck     = true;
                        }
                    }
                }
            }
        }
        return handled;
    }
}

private extern(C) ptrdiff_t recv(int sockfd, void* buf, size_t len, int flags) nothrow @nogc;
private enum int MSG_DONTWAIT = 0x40;

static assert(__traits(compiles, () nothrow @nogc {
    PowerlinkManagingNode mn;
    ubyte[4] ids = [1, 2, 3, 4];
    mn.initialize("EPL", ids[], 1_000, 35, 3, 250);
    mn.stepCycleNogc(null, 1_000_000UL, 0.2);
    ubyte[80] bad = 0x55;
    ParsedEplFrame pf;
    cast(void)eplParseInboundFrameNogc(bad[], pf);
}));
