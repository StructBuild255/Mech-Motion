module transports.powerlink;

import core.atomic : pause;
import core.stdc.string : memcpy, memset;
import mech.abi.shm : MechShmLayout;
import mech.abi.motion : MOTION_MAX_AXES, MOTION_BUS_EPL;
import core.cia402;
import core.raw_link;
import core.shm_bridge;

// ============================================================================
// Ethernet POWERLINK Managing Node (EPSG DS 301 v1.3 / CiA DS-402)
// EtherType 0x88AB | MN Node ID = 240 (0xF0) | CN Node IDs = 1..239
// Byte-exact wire structures verified against EPSG DS 301 / openPOWERLINK frame.h,
// sdoseq.c (4-way SDO Sequence Layer), pdou.c (64-bit 0x1600/0x1A00 PDO mapping),
// and packet-epl.c (SoA UnspecifiedInvite = 0xFF).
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
enum ubyte EPL_NMT_CS_BASIC_ETHERNET    = 0x1E;
enum ubyte EPL_NMT_CS_STOPPED           = 0x4D;
enum ubyte EPL_NMT_CS_PRE_OPERATIONAL_2 = 0x5D;
enum ubyte EPL_NMT_CS_READY_TO_OPERATE  = 0x6D;
enum ubyte EPL_NMT_CS_OPERATIONAL       = 0xFD;
enum ubyte EPL_NMT_MS_OPERATIONAL       = 0xFD;

// EPSG DS 301 SoA RequestedServiceID vs ASnd ServiceID
// CRITICAL: In SoA, UnspecifiedInvite (granting SDO ASnd slot) is 0xFF (0x05 is Reserved in SoA!).
// In ASnd, ServiceID for SDO is 0x05.
enum ubyte EPL_SVC_NONE              = 0x00;
enum ubyte EPL_SVC_IDENT             = 0x01; // SoA IdentRequest & ASnd IdentResponse
enum ubyte EPL_SVC_STATUS            = 0x02; // SoA StatusRequest & ASnd StatusResponse
enum ubyte EPL_SVC_NMT_INVITE        = 0x03; // SoA NMTRequestInvite & ASnd NMTRequest
enum ubyte EPL_SVC_NMT_COMMAND       = 0x04; // ASnd NMTCommandService
enum ubyte EPL_SVC_SDO               = 0x05; // ASnd SDO ServiceID
enum ubyte EPL_SOA_UNSPEC_INVITE     = 0xFF; // SoA UnspecifiedInvite (for CN SDO over ASnd)

// EPSG DS 301 NMT Command IDs (ASnd NMTCommandService)
enum ubyte EPL_NMT_CMD_START_NODE      = 0x21;
enum ubyte EPL_NMT_CMD_STOP_NODE       = 0x22;
enum ubyte EPL_NMT_CMD_ENTER_PRE_OP_2  = 0x23;
enum ubyte EPL_NMT_CMD_ENABLE_READY_OP = 0x24;
enum ubyte EPL_NMT_CMD_RESET_NODE      = 0x28;
enum ubyte EPL_NMT_CMD_RESET_COMM      = 0x29;
enum ubyte EPL_NMT_CMD_RESET_CONFIG    = 0x2A;
enum ubyte EPL_NMT_CMD_SW_RESET        = 0x2B;

// EPSG DS 301 SDO Sequence & Command Layer Constants (oplk/frame.h & sdoseq.c)
enum ubyte EPL_SDO_SEQ_CON_MASK        = 0x03;
enum ubyte EPL_SDO_SEQ_NUM_MASK        = 0xFC;
enum ubyte EPL_SDO_SEQ_CON_NO_CON      = 0x00;
enum ubyte EPL_SDO_SEQ_CON_INIT        = 0x01;
enum ubyte EPL_SDO_SEQ_CON_VALID       = 0x02;

enum ubyte EPL_SDO_CMD_WRITE_BY_INDEX  = 0x01;
enum ubyte EPL_SDO_CMD_READ_BY_INDEX   = 0x02;
enum ubyte EPL_SDO_FLAG_ABORT          = 0x40; // SDO_CMDL_FLAG_ABORT
enum ubyte EPL_SDO_FLAG_RESPONSE       = 0x80; // SDO_CMDL_FLAG_RESPONSE

enum ubyte EPL_PDO_FLAG_RD = 0x01; // PLK_FRAME_FLAG1_RD

/// Encode an EPSG DS 301 64-bit PDO mapping entry (`0x1600` / `0x1A00` `AU64`, verified in `pdou.c:1742`).
ulong eplEncodePdoMapU64(ushort index, ubyte subIndex, ushort bitOffset, ushort bitSize) nothrow @nogc pure {
    return cast(ulong)index
         | (cast(ulong)subIndex  << 16)
         | (cast(ulong)bitOffset << 32)
         | (cast(ulong)bitSize   << 48);
}

// ============================================================================
// EPSG DS 301 Wire Frame Layouts (Offsets 0..N, verified against oplk/frame.h)
// ============================================================================

align(1) struct EplFramePrefix {
    align(1):
    ubyte[6] dstMac;      // 0..5
    ubyte[6] srcMac;      // 6..11
    ushort   etherTypeBe; // 12..13 (0xAB88 on LE)
    ubyte    msgType;     // 14
    ubyte    dstNode;     // 15
    ubyte    srcNode;     // 16
}
static assert(EplFramePrefix.sizeof == 17);

/// `tSocFrame` (Offsets 17..35)
align(1) struct EplSocPayload {
    align(1):
    ubyte reserved1;      // 17
    ubyte flag1;          // 18 (bit 7 = MC, bit 6 = PS)
    ubyte flag2;          // 19
    uint  netTimeSecLe;   // 20..23
    uint  netTimeNsecLe;  // 24..27
    ulong relTimeUsLe;    // 28..35
}
static assert(EplSocPayload.sizeof == 19);

/// `tPreqFrame` header (Offsets 17..23; PDO payload starts at Offset 24)
align(1) struct EplPreqHeader {
    align(1):
    ubyte  reserved1;     // 17
    ubyte  flag1;         // 18 (bit 0 = RD, bit 2 = EA, bit 5 = MS)
    ubyte  flag2;         // 19
    ubyte  pdoVersion;    // 20
    ubyte  reserved2;     // 21
    ushort sizeLe;        // 22..23
}
static assert(EplPreqHeader.sizeof == 7);
static assert(EplFramePrefix.sizeof + EplPreqHeader.sizeof == 24);

/// `tPresFrame` header (Offsets 17..23; PDO payload starts at Offset 24)
align(1) struct EplPresHeader {
    align(1):
    ubyte  nmtStatus;     // 17
    ubyte  flag1;         // 18 (bit 0 = RD, bit 4 = EN, bit 5 = MS)
    ubyte  flag2;         // 19 (bits 0..2 = RS, bits 3..5 = PR)
    ubyte  pdoVersion;    // 20
    ubyte  reserved2;     // 21
    ushort sizeLe;        // 22..23
}
static assert(EplPresHeader.sizeof == 7);
static assert(EplFramePrefix.sizeof + EplPresHeader.sizeof == 24);

/// `tSoaFrame` fixed fields (Offsets 17..23)
align(1) struct EplSoaPayload {
    align(1):
    ubyte nmtStatus;        // 17 (0xFD = NMT_MS_OPERATIONAL)
    ubyte flag1;            // 18 (EA / ER)
    ubyte flag2;            // 19
    ubyte reqServiceId;     // 20 (EPL_SVC_* or EPL_SOA_UNSPEC_INVITE=0xFF)
    ubyte reqServiceTarget; // 21 (CN Node ID 1..239 or 0)
    ubyte powerlinkVersion; // 22 (0x20 = v2.0)
    ubyte flag3;            // 23
}
static assert(EplSoaPayload.sizeof == 7);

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

/// `tAsndFrame` + `tIdentResponse` core identity fields (Offsets 17..59; full frame up to 176B)
align(1) struct EplAsndIdentResponse {
    align(1):
    ubyte  serviceId;               // 17 (0x01)
    ubyte  flag1;                   // 18
    ubyte  flag2;                   // 19
    ubyte  nmtStatus;               // 20
    ubyte  identResponseFlags;      // 21
    ubyte  powerlinkProfileVersion; // 22
    ubyte  reserved1;               // 23
    uint   featureFlagsLe;          // 24..27
    ushort mtuLe;                   // 28..29
    ushort pollInSizeLe;            // 30..31
    ushort pollOutSizeLe;           // 32..33
    uint   responseTimeNsLe;        // 34..37
    ushort reserved2;               // 38..39
    uint   deviceTypeLe;            // 40..43 (0x00020192 = CiA 402 Servo Drive)
    uint   vendorIdLe;              // 44..47
    uint   productCodeLe;           // 48..51
    uint   revisionNoLe;            // 52..55
    uint   serialNoLe;              // 56..59
}
static assert(EplAsndIdentResponse.sizeof == 43);

/// `tAsndFrame` + `tStatusResponse` fixed header (Offsets 17..31)
align(1) struct EplAsndStatusResponse {
    align(1):
    ubyte    serviceId;     // 17 (0x02)
    ubyte    flag1;         // 18
    ubyte    flag2;         // 19
    ubyte    nmtStatus;     // 20
    ubyte[3] reserved1;     // 21..23
    ulong    staticErrorLe; // 24..31
}
static assert(EplAsndStatusResponse.sizeof == 15);

/// First `tErrHistoryEntry` header following `tStatusResponse` (Offsets 32..35)
align(1) struct EplErrHistoryHead {
    align(1):
    ushort entryTypeLe; // 32..33
    ushort errorCodeLe; // 34..35
}
static assert(EplErrHistoryHead.sizeof == 4);

/// `tAsndFrame` + `tNmtCommandService` (Offsets 17..51; target CN node is in `EplFramePrefix.dstNode`)
align(1) struct EplAsndNmtCommand {
    align(1):
    ubyte     serviceId;   // 17 (0x04)
    ubyte     nmtCmdId;    // 18 (EPL_NMT_CMD_*)
    ubyte     reserved1;   // 19
    ubyte[32] cmdData;     // 20..51
}
static assert(EplAsndNmtCommand.sizeof == 35);

/// `tAsndFrame` + `tAsySdoSeq` header (Offsets 17..21)
align(1) struct EplAsndSdoSeqHeader {
    align(1):
    ubyte    serviceId;      // 17 (0x05)
    ubyte    recvSeqNumCon;  // 18 (bits 7..2 = recvSeqNum, bits 1..0 = rcon)
    ubyte    sendSeqNumCon;  // 19 (bits 7..2 = sendSeqNum, bits 1..0 = scon)
    ubyte[2] reserved;       // 20..21
}
static assert(EplAsndSdoSeqHeader.sizeof == 5);
static assert(EplFramePrefix.sizeof + EplAsndSdoSeqHeader.sizeof == 22);

/// `tAsySdoCom` fixed header (Offsets 22..29)
align(1) struct EplAsndSdoComHeader {
    align(1):
    ubyte  reserved1;     // 22
    ubyte  transId;       // 23
    ubyte  sdoFlags;      // 24 (0x00 req, 0x80 response, 0x40 abort)
    ubyte  sdoCmdId;      // 25 (0x01 WriteByIndex, 0x02 ReadByIndex)
    ushort segmentSizeLe; // 26..27
    ushort reserved2;     // 28..29
}
static assert(EplAsndSdoComHeader.sizeof == 8);

/// `WriteByIndex` subheader (Offsets 30..33; followed by 1..8 expedited payload bytes at Offset 34)
align(1) struct EplSdoWriteByIndexSubHdr {
    align(1):
    ushort indexLe;   // 30..31
    ubyte  subIndex;  // 32
    ubyte  reserved3; // 33
}
static assert(EplSdoWriteByIndexSubHdr.sizeof == 4);

private ushort bswap16Epl(ushort v) nothrow @nogc pure {
    return cast(ushort)((v >> 8) | (v << 8));
}

private ushort readLe16Epl(const(ubyte)* p) nothrow @nogc pure {
    return cast(ushort)(cast(ushort)p[0] | (cast(ushort)p[1] << 8));
}

private int readLe32SignedEpl(const(ubyte)* p) nothrow @nogc pure {
    const uint u = cast(uint)p[0]
                 | (cast(uint)p[1] << 8)
                 | (cast(uint)p[2] << 16)
                 | (cast(uint)p[3] << 24);
    return cast(int)u;
}

private void writeLe16Epl(ubyte* p, ushort v) nothrow @nogc pure {
    p[0] = cast(ubyte)(v & 0xFFU);
    p[1] = cast(ubyte)((v >> 8) & 0xFFU);
}

private void writeLe32SignedEpl(ubyte* p, int v) nothrow @nogc pure {
    const uint u = cast(uint)v;
    p[0] = cast(ubyte)(u & 0xFFU);
    p[1] = cast(ubyte)((u >> 8) & 0xFFU);
    p[2] = cast(ubyte)((u >> 16) & 0xFFU);
    p[3] = cast(ubyte)((u >> 24) & 0xFFU);
}

private void writeLe64Epl(ubyte* p, ulong v) nothrow @nogc pure {
    for (size_t i = 0; i < 8; ++i) {
        p[i] = cast(ubyte)((v >> (i * 8)) & 0xFFUL);
    }
}

private size_t padMinEthFrame(ubyte[] buf, size_t rawLen) nothrow @nogc pure {
    const size_t wireLen = rawLen < 60 ? 60 : rawLen;
    if (wireLen > rawLen) {
        memset(buf.ptr + rawLen, 0, wireLen - rawLen);
    }
    return wireLen;
}

// ============================================================================
// Zero-Allocation `@nogc nothrow` Diagnostic String Builders
// ============================================================================

private void msgPutStr(ref char[96] b, ref size_t p, const(char)[] s) nothrow @nogc pure {
    for (size_t i = 0; i < s.length && p + 1 < b.length; ++i) b[p++] = s[i];
}

private void msgPutHexNib(ref char[96] b, ref size_t p, ubyte nib) nothrow @nogc pure {
    if (p + 1 >= b.length) return;
    const ubyte v = nib & 0x0FU;
    b[p++] = v < 10 ? cast(char)('0' + v) : cast(char)('A' + (v - 10));
}

private void msgPutHex8(ref char[96] b, ref size_t p, ubyte v) nothrow @nogc pure {
    msgPutStr(b, p, "0x");
    msgPutHexNib(b, p, cast(ubyte)(v >> 4));
    msgPutHexNib(b, p, v);
}

private void msgPutHex16(ref char[96] b, ref size_t p, ushort v) nothrow @nogc pure {
    msgPutStr(b, p, "0x");
    msgPutHexNib(b, p, cast(ubyte)(v >> 12));
    msgPutHexNib(b, p, cast(ubyte)(v >> 8));
    msgPutHexNib(b, p, cast(ubyte)(v >> 4));
    msgPutHexNib(b, p, cast(ubyte)v);
}

private void msgPutHex32(ref char[96] b, ref size_t p, uint v) nothrow @nogc pure {
    msgPutStr(b, p, "0x");
    for (int sh = 28; sh >= 0; sh -= 4) {
        msgPutHexNib(b, p, cast(ubyte)((v >> sh) & 0x0FU));
    }
}

private void msgPutU32(ref char[96] b, ref size_t p, uint v) nothrow @nogc pure {
    if (v == 0U) {
        if (p + 1 < b.length) b[p++] = '0';
        return;
    }
    char[12] rev = void;
    size_t rp = 0;
    uint x = v;
    while (x > 0U && rp < rev.length) {
        rev[rp++] = cast(char)('0' + (x % 10U));
        x /= 10U;
    }
    while (rp > 0 && p + 1 < b.length) b[p++] = rev[--rp];
}

const(char)[] eplNmtStateLabelNogc(ubyte st) nothrow @nogc pure {
    switch (st) {
        case EPL_NMT_CS_NOT_ACTIVE:        return "NOT_ACTIVE";
        case EPL_NMT_CS_PRE_OPERATIONAL_1: return "PRE_OPERATIONAL_1";
        case EPL_NMT_CS_BASIC_ETHERNET:    return "BASIC_ETHERNET";
        case EPL_NMT_CS_STOPPED:           return "STOPPED";
        case EPL_NMT_CS_PRE_OPERATIONAL_2: return "PRE_OPERATIONAL_2";
        case EPL_NMT_CS_READY_TO_OPERATE:  return "READY_TO_OPERATE";
        case EPL_NMT_CS_OPERATIONAL:       return "OPERATIONAL";
        default:                           return "STATE";
    }
}

/// Build an EPL `SoC` (`0x01`) multicast frame (`>= 60` bytes).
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
    pl.reserved1     = 0;
    pl.flag1         = 0;
    pl.flag2         = 0;
    pl.netTimeSecLe  = cast(uint)(nowNs / 1_000_000_000UL);
    pl.netTimeNsecLe = cast(uint)(nowNs % 1_000_000_000UL);
    pl.relTimeUsLe   = relTimeUs;
    return padMinEthFrame(outBuf, RAW);
}

/// Build an EPL `PReq` (`0x03`) frame targeting `cnNodeId` (`1..239`).
/// `rxPdoBytes` selects `0` (unmapped poll), `6` (compact DS-402 `0x6040` + `0x607A`), or `28` (`EplCia402RxPdo`).
size_t eplBuildPreqFrameNogc(
    ubyte[] outBuf,
    const ref ubyte[6] dstMac,
    const ref ubyte[6] srcMac,
    ubyte cnNodeId,
    bool rdReady,
    ubyte pdoVersion,
    ushort rxPdoBytes,
    const ref EplCia402RxPdo rxPdo
) nothrow @nogc pure {
    if (outBuf.length < 128 || cnNodeId == 0 || cnNodeId >= EPL_NODE_MN) return 0;

    const ushort pdoBytes = (rxPdoBytes == 0 || rxPdoBytes == 6) ? rxPdoBytes : cast(ushort)EplCia402RxPdo.sizeof;

    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = dstMac;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_PREQ;
    pfx.dstNode     = cnNodeId;
    pfx.srcNode     = EPL_NODE_MN;

    auto hdr = cast(EplPreqHeader*)(outBuf.ptr + EplFramePrefix.sizeof);
    hdr.reserved1  = 0;
    hdr.flag1      = (rdReady && pdoBytes > 0) ? EPL_PDO_FLAG_RD : 0;
    hdr.flag2      = 0;
    hdr.pdoVersion = pdoVersion;
    hdr.reserved2  = 0;
    hdr.sizeLe     = pdoBytes;

    ubyte* pl = outBuf.ptr + EplFramePrefix.sizeof + EplPreqHeader.sizeof;
    if (pdoBytes >= EplCia402RxPdo.sizeof) {
        memcpy(pl, &rxPdo, EplCia402RxPdo.sizeof);
    } else if (pdoBytes == 6) {
        writeLe16Epl(pl + 0, rxPdo.controlword);
        writeLe32SignedEpl(pl + 2, rxPdo.targetPos);
    }

    return padMinEthFrame(outBuf, EplFramePrefix.sizeof + EplPreqHeader.sizeof + pdoBytes);
}

/// Build an EPL `SoA` (`0x05`) multicast frame inviting `targetNode` for `reqServiceId` (`>= 60` bytes).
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
    soa.flag1            = 0;
    soa.flag2            = 0;
    soa.reqServiceId     = reqServiceId;
    soa.reqServiceTarget = targetNode;
    soa.powerlinkVersion = 0x20;
    soa.flag3            = 0;
    return padMinEthFrame(outBuf, RAW);
}

/// Build an `ASnd` (`0x06`) `NMTCommandService` frame (`NMTStartNode`, `NMTEnterPreOperational2`, `NMTResetConfiguration`, etc.).
size_t eplBuildAsndNmtCmdNogc(
    ubyte[] outBuf,
    const ref ubyte[6] dstMac,
    const ref ubyte[6] srcMac,
    ubyte dstNodeId,
    ubyte nmtCmdId
) nothrow @nogc pure {
    enum size_t RAW = EplFramePrefix.sizeof + EplAsndNmtCommand.sizeof;
    if (outBuf.length < 60) return 0;
    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = dstNodeId == EPL_NODE_BROADCAST ? EPL_MC_ASND : dstMac;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_ASND;
    pfx.dstNode     = dstNodeId;
    pfx.srcNode     = EPL_NODE_MN;

    auto cmd = cast(EplAsndNmtCommand*)(outBuf.ptr + EplFramePrefix.sizeof);
    memset(cmd, 0, EplAsndNmtCommand.sizeof);
    cmd.serviceId = EPL_SVC_NMT_COMMAND;
    cmd.nmtCmdId  = nmtCmdId;
    return padMinEthFrame(outBuf, RAW);
}

/// Build an `ASnd` (`0x06`) SDO Sequence Layer initialization/ack/close frame (`Offsets 17..21`, padded to `60` bytes).
size_t eplBuildAsndSdoSeqOnlyNogc(
    ubyte[] outBuf,
    const ref ubyte[6] dstMac,
    const ref ubyte[6] srcMac,
    ubyte dstNode,
    ubyte srcNode,
    ubyte recvSeqNumCon,
    ubyte sendSeqNumCon
) nothrow @nogc pure {
    enum size_t RAW = EplFramePrefix.sizeof + EplAsndSdoSeqHeader.sizeof;
    if (outBuf.length < 60) return 0;
    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = dstMac;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_ASND;
    pfx.dstNode     = dstNode;
    pfx.srcNode     = srcNode;

    auto seq = cast(EplAsndSdoSeqHeader*)(outBuf.ptr + EplFramePrefix.sizeof);
    memset(seq, 0, EplAsndSdoSeqHeader.sizeof);
    seq.serviceId     = EPL_SVC_SDO;
    seq.recvSeqNumCon = recvSeqNumCon;
    seq.sendSeqNumCon = sendSeqNumCon;
    return padMinEthFrame(outBuf, RAW);
}

/// Build an `ASnd` (`0x06`) Expedited `WriteByIndex` SDO request or response frame (`1`, `2`, `4`, or `8` data bytes).
size_t eplBuildAsndSdoWriteNogc(
    ubyte[] outBuf,
    const ref ubyte[6] dstMac,
    const ref ubyte[6] srcMac,
    ubyte dstNode,
    ubyte srcNode,
    ubyte recvSeqNumCon,
    ubyte sendSeqNumCon,
    ubyte transId,
    ubyte sdoFlags,
    ushort index,
    ubyte subIndex,
    ubyte dataBytes,
    ulong valueLe
) nothrow @nogc pure {
    if (outBuf.length < 64 || (dataBytes != 1 && dataBytes != 2 && dataBytes != 4 && dataBytes != 8)) return 0;

    auto pfx = cast(EplFramePrefix*)outBuf.ptr;
    pfx.dstMac      = dstMac;
    pfx.srcMac      = srcMac;
    pfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
    pfx.msgType     = EPL_MSG_ASND;
    pfx.dstNode     = dstNode;
    pfx.srcNode     = srcNode;

    const size_t seqOff = EplFramePrefix.sizeof;
    const size_t comOff = seqOff + EplAsndSdoSeqHeader.sizeof;
    const size_t subOff = comOff + EplAsndSdoComHeader.sizeof;
    const size_t valOff = subOff + EplSdoWriteByIndexSubHdr.sizeof;

    memset(outBuf.ptr + seqOff, 0, EplAsndSdoSeqHeader.sizeof + EplAsndSdoComHeader.sizeof + EplSdoWriteByIndexSubHdr.sizeof + 8);

    auto seq = cast(EplAsndSdoSeqHeader*)(outBuf.ptr + seqOff);
    seq.serviceId     = EPL_SVC_SDO;
    seq.recvSeqNumCon = recvSeqNumCon;
    seq.sendSeqNumCon = sendSeqNumCon;

    const bool isResp = (sdoFlags & EPL_SDO_FLAG_RESPONSE) != 0;
    auto com = cast(EplAsndSdoComHeader*)(outBuf.ptr + comOff);
    com.transId       = transId;
    com.sdoFlags      = sdoFlags;
    com.sdoCmdId      = EPL_SDO_CMD_WRITE_BY_INDEX;
    com.segmentSizeLe = isResp ? 0 : cast(ushort)(EplSdoWriteByIndexSubHdr.sizeof + dataBytes);

    if (isResp) {
        return padMinEthFrame(outBuf, subOff);
    }

    auto sub = cast(EplSdoWriteByIndexSubHdr*)(outBuf.ptr + subOff);
    sub.indexLe  = index;
    sub.subIndex = subIndex;

    writeLe64Epl(outBuf.ptr + valOff, valueLe);
    return padMinEthFrame(outBuf, valOff + dataBytes);
}

struct ParsedEplFrame {
    ubyte     msgType;
    ubyte     dstNode;
    ubyte     srcNode;
    ubyte[6]  srcMac;
    // PRes fields
    ubyte          presNmtStatus;
    ubyte          presFlags;
    ubyte          presPdoVersion;
    ushort         presPdoSize;
    ubyte[16]      presHeadBytes;
    bool           hasTxPdo;
    EplCia402TxPdo txPdo;
    // ASnd fields
    ubyte                 asndServiceId;
    EplAsndIdentResponse  identResp;
    EplAsndStatusResponse statusResp;
    ushort                statusErrCode;
    EplAsndSdoSeqHeader   sdoSeq;
    bool                  hasSdoCom;
    EplAsndSdoComHeader   sdoCom;
    uint                  sdoAbortCode;
}

/// Strictly bounds-checked `@nogc nothrow` parser for inbound `0x88AB` EPL CN frames (`PRes` & `ASnd`, fuzz-hardened).
bool eplParseInboundFrameNogc(const(ubyte)[] frame, out ParsedEplFrame parsed) nothrow @nogc pure {
    parsed = ParsedEplFrame.init;
    if (frame.length < EplFramePrefix.sizeof || frame.length > 1522) return false;

    const auto pfx = cast(const(EplFramePrefix)*)frame.ptr;
    if (pfx.etherTypeBe != bswap16Epl(ETHERTYPE_POWERLINK)) return false;
    if ((pfx.msgType & 0x80U) != 0) return false; // Bit 7 reserved == 0 in EPSG DS 301
    if (pfx.srcNode == 0 || pfx.srcNode >= EPL_NODE_MN) return false; // Valid CN Node IDs are 1..239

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
        if (pdoSize > 256 || EplPresHeader.sizeof + pdoSize > plRem) return false;

        parsed.presNmtStatus  = hdr.nmtStatus;
        parsed.presFlags      = hdr.flag1;
        parsed.presPdoVersion = hdr.pdoVersion;
        parsed.presPdoSize    = hdr.sizeLe;

        const ubyte* pdoPtr = frame.ptr + plOff + EplPresHeader.sizeof;
        const size_t hbCopy = pdoSize < parsed.presHeadBytes.length ? pdoSize : parsed.presHeadBytes.length;
        if (hbCopy > 0) memcpy(parsed.presHeadBytes.ptr, pdoPtr, hbCopy);

        if (pdoSize >= EplCia402TxPdo.sizeof) {
            memcpy(&parsed.txPdo, pdoPtr, EplCia402TxPdo.sizeof);
            parsed.hasTxPdo = true;
        } else if (pdoSize >= 2) {
            // Compact CiA DS-402 TxPDO1 layouts:
            //   6B = Statusword(0..1) + ActualPos(2..5)
            //   8B = Statusword(0..1) + ActualPos(2..5) + ErrorCode(6..7)
            //  10B = Statusword(0..1) + ActualPos(2..5) + ActualVel(6..9)
            //  12B = Statusword(0..1) + ActualPos(2..5) + ActualVel(6..9) + ErrorCode(10..11)
            parsed.txPdo.statusword = readLe16Epl(pdoPtr + 0);
            if (pdoSize >= 6) parsed.txPdo.actualPos = readLe32SignedEpl(pdoPtr + 2);
            if (pdoSize == 8) {
                parsed.txPdo.errorCode = readLe16Epl(pdoPtr + 6);
            } else if (pdoSize >= 10) {
                parsed.txPdo.actualVel = readLe32SignedEpl(pdoPtr + 6);
                if (pdoSize >= 12) parsed.txPdo.errorCode = readLe16Epl(pdoPtr + 10);
            }
            parsed.hasTxPdo = true;
        }
        return true;
    } else if (pfx.msgType == EPL_MSG_ASND) {
        if (plRem < 5) return false;
        const ubyte svc = frame[plOff];
        parsed.asndServiceId = svc;
        if (svc == EPL_SVC_IDENT) {
            if (plRem < EplAsndIdentResponse.sizeof) return false;
            memcpy(&parsed.identResp, frame.ptr + plOff, EplAsndIdentResponse.sizeof);
            return true;
        } else if (svc == EPL_SVC_STATUS) {
            if (plRem < EplAsndStatusResponse.sizeof) return false;
            memcpy(&parsed.statusResp, frame.ptr + plOff, EplAsndStatusResponse.sizeof);
            if (plRem >= EplAsndStatusResponse.sizeof + EplErrHistoryHead.sizeof) {
                const auto eh = cast(const(EplErrHistoryHead)*)(frame.ptr + plOff + EplAsndStatusResponse.sizeof);
                if (eh.entryTypeLe != 0) parsed.statusErrCode = eh.errorCodeLe;
            }
            return true;
        } else if (svc == EPL_SVC_SDO) {
            if (plRem < EplAsndSdoSeqHeader.sizeof) return false;
            memcpy(&parsed.sdoSeq, frame.ptr + plOff, EplAsndSdoSeqHeader.sizeof);
            const ubyte rcon = parsed.sdoSeq.recvSeqNumCon & EPL_SDO_SEQ_CON_MASK;
            const ubyte scon = parsed.sdoSeq.sendSeqNumCon & EPL_SDO_SEQ_CON_MASK;
            if (rcon == 0 && scon == 0 && plRem > EplAsndSdoSeqHeader.sizeof) return false;
            const size_t remAfterSeq = plRem - EplAsndSdoSeqHeader.sizeof;
            if (remAfterSeq >= EplAsndSdoComHeader.sizeof) {
                memcpy(&parsed.sdoCom, frame.ptr + plOff + EplAsndSdoSeqHeader.sizeof, EplAsndSdoComHeader.sizeof);
                if (parsed.sdoCom.segmentSizeLe > 256) return false;
                parsed.hasSdoCom = true;
                if ((parsed.sdoCom.sdoFlags & EPL_SDO_FLAG_ABORT) != 0 &&
                    remAfterSeq >= EplAsndSdoComHeader.sizeof + 4) {
                    parsed.sdoAbortCode = cast(uint)readLe32SignedEpl(
                        frame.ptr + plOff + EplAsndSdoSeqHeader.sizeof + EplAsndSdoComHeader.sizeof);
                }
            }
            return true;
        }
        return false;
    }
    return false;
}

private void spinDelayUsNogc(uint delayUs) nothrow @nogc {
    if (delayUs == 0U) return;
    const ulong deadline = monotonicNs() + cast(ulong)delayUs * 1_000UL;
    while (monotonicNs() < deadline) {
        pause();
    }
}

/// One expedited SDO `WriteByIndex` step executed during `PRE_OPERATIONAL_2` CN configuration.
private struct EplSdoConfigEntry {
    ushort index;
    ubyte  subIndex;
    ubyte  dataBytes;
    ulong  value;
}

private EplSdoConfigEntry buildCnSdoStepNogc(uint stepIdx, uint cycleUs, bool errObjSupported) nothrow @nogc pure {
    switch (stepIdx) {
        case 0:  return EplSdoConfigEntry(0x1006, 0x00, 4, cycleUs); // NMT_CycleLen_U32 (us)
        // Configure RxPDO0 (0x1400 / 0x1600): Controlword (0x6040, 16b @ 0) + TargetPos (0x607A, 32b @ 16) = 6B
        case 1:  return EplSdoConfigEntry(0x1600, 0x00, 1, 0);
        case 2:  return EplSdoConfigEntry(0x1400, 0x01, 1, 0); // NodeID 0 = PReq
        case 3:  return EplSdoConfigEntry(0x1400, 0x02, 1, 0); // MappingVersion 0
        case 4:  return EplSdoConfigEntry(0x1600, 0x01, 8, eplEncodePdoMapU64(0x6040, 0x00, 0,  16));
        case 5:  return EplSdoConfigEntry(0x1600, 0x02, 8, eplEncodePdoMapU64(0x607A, 0x00, 16, 32));
        case 6:  return EplSdoConfigEntry(0x1600, 0x00, 1, 2);
        // Configure TxPDO0 (0x1800 / 0x1A00): Statusword (0x6041, 16b @ 0) + ActualPos (0x6064, 32b @ 16) [+ ErrorCode (0x603F, 16b @ 48)]
        case 7:  return EplSdoConfigEntry(0x1A00, 0x00, 1, 0);
        case 8:  return EplSdoConfigEntry(0x1800, 0x02, 1, 0); // MappingVersion 0
        case 9:  return EplSdoConfigEntry(0x1A00, 0x01, 8, eplEncodePdoMapU64(0x6041, 0x00, 0,  16));
        case 10: return EplSdoConfigEntry(0x1A00, 0x02, 8, eplEncodePdoMapU64(0x6064, 0x00, 16, 32));
        case 11: return EplSdoConfigEntry(0x1A00, 0x03, 8, eplEncodePdoMapU64(0x603F, 0x00, 48, 16));
        case 12: return EplSdoConfigEntry(0x1A00, 0x00, 1, errObjSupported ? 3 : 2);
        default: return EplSdoConfigEntry(0, 0, 0, 0);
    }
}
private enum uint EPL_CN_SDO_TOTAL_STEPS = 13U;

/// Asynchronous per-CN NMT boot state (progresses 1 non-blocking step per cycle without stalling operational CNs).
enum EplCnBootStage : ubyte {
    NotActive        = 0,  // Awaiting IdentResponse via SoA IdentRequest (never wipes active ResetConfiguration!)
    PreOp1           = 1,  // Identified; issue ASnd NMTEnterPreOperational2 (0x23) + StatusRequest
    WaitPreOp2       = 2,  // Poll StatusRequest until CN confirms NMT_CS_PRE_OPERATIONAL_2 (0x5D)
    SdoSeqSendInit   = 3,  // Step 1 of 4-way SDO Seq: send InitReq (rcon=0, scon=1) + UnspecifiedInvite (0xFF)
    SdoSeqWaitAck    = 4,  // Step 2 of 4-way SDO Seq: wait for CN InitAck (rcon=1, scon=1)
    SdoSeqSendResp   = 5,  // Step 3 of 4-way SDO Seq: send InitResp (rcon=1, scon=2) + UnspecifiedInvite (0xFF)
    SdoSeqWaitValid  = 6,  // Step 4 of 4-way SDO Seq: wait for CN InitValid (rcon=2, scon=2) -> Connected!
    SdoSendStep      = 7,  // Transmit current SDO WriteByIndex step cleanly inside Async Phase
    SdoWaitStepAck   = 8,  // Invite CN via UnspecifiedInvite (0xFF) to collect SDO Command Layer response
    SdoSeqAckFinal   = 9,  // Acknowledge final CN SDO response (sdocomclt.c:675 sdoseq_sendData NULL)
    SdoSeqClose      = 10, // Close SDO Seq connection (cfmu.c:663 sdoseq_deleteCon rcon=0, scon=0)
    SdoResetConf     = 11, // Rate-limited NMTResetConfiguration (0x2A) to activate 0x1006 + PDOs in DLL
    WaitResetConf    = 12, // Quiet window while CN completes GS_RESET_CONFIGURATION -> CS_NOT_ACTIVE -> PreOp1
    EnableReadyOp    = 13, // Begin isochronous PReq(RD=0) polling + issue ASnd NMTEnableReadyToOperate (0x24)
    WaitReadyToOp    = 14, // Poll PReq/PRes until CN answers PRes(0x6D), issue NMTStartNode (0x21), confirm PRes(0xFD)
    Operational      = 15  // Cyclic 1 kHz PReq/PRes active; strict max_missed_pres 0xFF38 watchdog
}

struct EplControlledNode {
    ubyte           nodeId             = 1;
    ubyte[6]        unicastMac         = EPL_MC_ASND;
    bool            macKnown           = false;
    bool            configActivated    = false;
    bool            sdoCycleLenOk      = false;
    bool            sdoRxMapOk         = true;
    bool            sdoTxMapOk         = true;
    bool            compact6ByteRxPdo  = false;
    bool            txErrObjMapped     = true;
    EplCnBootStage  bootStage          = EplCnBootStage.NotActive;
    ubyte           nmtState           = EPL_NMT_CS_NOT_ACTIVE;
    ubyte           lastLoggedNmt      = EPL_NMT_CS_NOT_ACTIVE;
    ushort          lastLoggedErr      = 0;
    bool            online             = false;
    bool            everOperational    = false;
    uint            missedPres         = 0;
    uint            asyncRetryTicks    = 0;
    uint            sdoBudgetTicks     = 0;
    uint            sdoStepIdx         = 0;
    uint            sdoStepCount       = 1;
    uint            bootWaitTicks      = 0;
    uint            resetConfCount     = 0;
    ulong           lastResetConfCycle = 0;
    ubyte           sdoTransId         = 0;
    ubyte           sdoMySeq           = 0;
    ubyte           sdoPeerSeq         = 0;
    ubyte           rxPdoVersion       = 0;
    ushort          pollInSize         = 0;
    ushort          pollOutSize        = 0;
    ushort          respTimeUs         = 0;
    ushort          lastPresPdoSize    = 0;
    ubyte[8]        lastPresHead8      = 0;
    uint            deviceType         = 0;
    uint            vendorId           = 0;
    uint            productCode        = 0;
    ushort          latchedFault       = 0;
    Cia402Sequencer seq;
    Cia402WireIn    lastFb;
    uint            lastDout           = 0;
}

/// `@nogc nothrow` Ethernet POWERLINK Managing Node (`Node ID 240` / `0xF0`).
struct PowerlinkManagingNode {
    RawPacketLink link;
    ShmBusBridge  bridge;
    uint          cnCount        = 0;
    uint          cycleUs        = 1_000;
    uint          presTimeoutUs  = 35;  // Hub-safe sequential per-CN PRes window
    uint          maxMissedPres  = 3;   // Latch 0xFF38 after 3 missed PRes frames in OPERATIONAL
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

    private void beginCnSdoConfigPhaseNogc(ref EplControlledNode cn) nothrow @nogc {
        cn.sdoStepIdx        = 0;
        // Loopback SimPowerlinkHub already uses the fixed 28B/20B profile (only needs step 0 = 0x1006);
        // real hardware CNs execute all 13 steps (0x1006 + 0x1400/0x1600 RxPDO + 0x1800/0x1A00 TxPDO).
        cn.sdoStepCount      = link.isLoopback ? 1U : EPL_CN_SDO_TOTAL_STEPS;
        cn.sdoCycleLenOk     = false;
        cn.sdoRxMapOk        = true;
        cn.sdoTxMapOk        = true;
        cn.compact6ByteRxPdo = false;
        cn.txErrObjMapped    = true;
        cn.sdoMySeq          = 0;
        cn.sdoPeerSeq        = 0;
        cn.sdoBudgetTicks    = 0;
        cn.asyncRetryTicks   = 0;
        cn.bootStage         = EplCnBootStage.SdoSeqSendInit;
    }

    private void recordCnNmtTransitionNogc(ref EplControlledNode cn, ubyte newState, bool fromPres = false) nothrow @nogc {
        cn.nmtState = newState;
        if (newState == cn.lastLoggedNmt) return;
        const ubyte prev = cn.lastLoggedNmt;
        cn.lastLoggedNmt = newState;

        char[96] m = 0;
        size_t p = 0;
        msgPutStr(m, p, "NMT ");
        msgPutHex8(m, p, prev);
        msgPutStr(m, p, " -> ");
        msgPutHex8(m, p, newState);
        msgPutStr(m, p, " (");
        msgPutStr(m, p, eplNmtStateLabelNogc(newState));
        msgPutStr(m, p, ")");
        if (newState == EPL_NMT_CS_OPERATIONAL && fromPres) {
            msgPutStr(m, p, " sw=");
            msgPutHex16(m, p, cn.lastFb.statusword);
            msgPutStr(m, p, " pdo=");
            msgPutU32(m, p, cn.lastPresPdoSize);
            msgPutStr(m, p, "B h=");
            for (size_t b = 0; b < 8; ++b) {
                msgPutHexNib(m, p, cast(ubyte)(cn.lastPresHead8[b] >> 4));
                msgPutHexNib(m, p, cn.lastPresHead8[b]);
            }
        }
        g_motion_diag_ring.enqueueNogc(DIAG_SEV_INFO, newState, bridge.busSlice(), cn.nodeId, m[0 .. p]);
    }

    private void handleInboundAsndNogc(const ref ParsedEplFrame pf) nothrow @nogc {
        for (uint i = 0; i < cnCount; ++i) {
            if (cns[i].nodeId != pf.srcNode) continue;
            auto cn = &cns[i];
            cn.unicastMac = pf.srcMac;
            cn.macKnown   = true;

            if (pf.asndServiceId == EPL_SVC_IDENT) {
                const bool firstIdent = (cn.bootStage == EplCnBootStage.NotActive);
                cn.deviceType  = pf.identResp.deviceTypeLe;
                cn.vendorId    = pf.identResp.vendorIdLe;
                cn.productCode = pf.identResp.productCodeLe;
                cn.pollInSize  = pf.identResp.pollInSizeLe;
                cn.pollOutSize = pf.identResp.pollOutSizeLe;
                const uint rUs = (pf.identResp.responseTimeNsLe + 999U) / 1_000U;
                cn.respTimeUs  = rUs <= 300U ? cast(ushort)rUs : 300;

                if (firstIdent && !cn.configActivated) {
                    char[96] m = 0;
                    size_t p = 0;
                    msgPutStr(m, p, "Ident dev=");
                    msgPutHex32(m, p, cn.deviceType);
                    msgPutStr(m, p, " ven=");
                    msgPutHex32(m, p, cn.vendorId);
                    msgPutStr(m, p, " prod=");
                    msgPutHex32(m, p, cn.productCode);
                    msgPutStr(m, p, " in=");
                    msgPutU32(m, p, cn.pollInSize);
                    msgPutStr(m, p, "B out=");
                    msgPutU32(m, p, cn.pollOutSize);
                    msgPutStr(m, p, "B rt=");
                    msgPutU32(m, p, cn.respTimeUs);
                    msgPutStr(m, p, "us");
                    g_motion_diag_ring.enqueueNogc(DIAG_SEV_INFO, EPL_SVC_IDENT, bridge.busSlice(), cn.nodeId, m[0 .. p]);
                }

                recordCnNmtTransitionNogc(*cn, pf.identResp.nmtStatus, false);
                if (firstIdent) {
                    if (pf.identResp.nmtStatus == EPL_NMT_CS_PRE_OPERATIONAL_2) {
                        if (cn.configActivated) {
                            cn.bootStage       = EplCnBootStage.EnableReadyOp;
                            cn.bootWaitTicks   = 0;
                            cn.asyncRetryTicks = 0;
                        } else {
                            beginCnSdoConfigPhaseNogc(*cn);
                        }
                    } else {
                        cn.bootStage       = EplCnBootStage.PreOp1;
                        cn.asyncRetryTicks = 0;
                    }
                }
            } else if (pf.asndServiceId == EPL_SVC_STATUS) {
                if (pf.statusErrCode != 0 && pf.statusErrCode != cn.lastLoggedErr) {
                    cn.lastLoggedErr = pf.statusErrCode;
                    char[96] em = 0;
                    size_t ep = 0;
                    msgPutStr(em, ep, "StatusResponse CN errCode=");
                    msgPutHex16(em, ep, pf.statusErrCode);
                    msgPutStr(em, ep, " nmt=");
                    msgPutHex8(em, ep, pf.statusResp.nmtStatus);
                    g_motion_diag_ring.enqueueNogc(DIAG_SEV_WARN, pf.statusErrCode, bridge.busSlice(), cn.nodeId, em[0 .. ep]);
                }
                if (pf.statusResp.nmtStatus != EPL_NMT_CS_OPERATIONAL || cn.online) {
                    recordCnNmtTransitionNogc(*cn, pf.statusResp.nmtStatus, false);
                } else {
                    cn.nmtState = pf.statusResp.nmtStatus;
                }

                if (cn.bootStage == EplCnBootStage.WaitPreOp2 &&
                    (pf.statusResp.nmtStatus == EPL_NMT_CS_PRE_OPERATIONAL_2 ||
                     pf.statusResp.nmtStatus == EPL_NMT_CS_READY_TO_OPERATE ||
                     pf.statusResp.nmtStatus == EPL_NMT_CS_OPERATIONAL)) {
                    if (cn.configActivated) {
                        cn.bootStage       = EplCnBootStage.EnableReadyOp;
                        cn.asyncRetryTicks = 0;
                        cn.bootWaitTicks   = 0;
                    } else {
                        beginCnSdoConfigPhaseNogc(*cn);
                    }
                }
            } else if (pf.asndServiceId == EPL_SVC_SDO) {
                const ubyte rcon = pf.sdoSeq.recvSeqNumCon & EPL_SDO_SEQ_CON_MASK;
                const ubyte scon = pf.sdoSeq.sendSeqNumCon & EPL_SDO_SEQ_CON_MASK;

                if (cn.bootStage == EplCnBootStage.SdoSeqWaitAck &&
                    rcon == EPL_SDO_SEQ_CON_INIT && scon == EPL_SDO_SEQ_CON_INIT) {
                    cn.sdoPeerSeq      = cast(ubyte)(pf.sdoSeq.sendSeqNumCon & EPL_SDO_SEQ_NUM_MASK);
                    cn.bootStage       = EplCnBootStage.SdoSeqSendResp;
                    cn.asyncRetryTicks = 0;
                } else if (cn.bootStage == EplCnBootStage.SdoSeqWaitValid &&
                           rcon == EPL_SDO_SEQ_CON_VALID && scon == EPL_SDO_SEQ_CON_VALID) {
                    cn.sdoMySeq        = cast(ubyte)(pf.sdoSeq.recvSeqNumCon & EPL_SDO_SEQ_NUM_MASK);
                    cn.sdoPeerSeq      = cast(ubyte)(pf.sdoSeq.sendSeqNumCon & EPL_SDO_SEQ_NUM_MASK);
                    cn.bootStage       = EplCnBootStage.SdoSendStep;
                    cn.asyncRetryTicks = 0;
                } else if (cn.bootStage == EplCnBootStage.SdoWaitStepAck &&
                           scon >= EPL_SDO_SEQ_CON_VALID && pf.hasSdoCom &&
                           pf.sdoCom.transId == cn.sdoTransId &&
                           ((pf.sdoCom.sdoFlags & EPL_SDO_FLAG_RESPONSE) != 0 || (pf.sdoCom.sdoFlags & EPL_SDO_FLAG_ABORT) != 0)) {
                    cn.sdoPeerSeq = cast(ubyte)(pf.sdoSeq.sendSeqNumCon & EPL_SDO_SEQ_NUM_MASK);
                    const bool aborted = (pf.sdoCom.sdoFlags & EPL_SDO_FLAG_ABORT) != 0;
                    const auto curEntry = buildCnSdoStepNogc(cn.sdoStepIdx, cycleUs, cn.txErrObjMapped);

                    if (aborted) {
                        char[96] am = 0;
                        size_t ap = 0;
                        msgPutStr(am, ap, "SDO abort step=");
                        msgPutU32(am, ap, cn.sdoStepIdx);
                        msgPutStr(am, ap, " idx=");
                        msgPutHex16(am, ap, curEntry.index);
                        msgPutStr(am, ap, ":");
                        msgPutHex8(am, ap, curEntry.subIndex);
                        msgPutStr(am, ap, " code=");
                        msgPutHex32(am, ap, pf.sdoAbortCode);
                        g_motion_diag_ring.enqueueNogc(DIAG_SEV_WARN, curEntry.index, bridge.busSlice(), cn.nodeId, am[0 .. ap]);
                    }

                    uint nextStep = cn.sdoStepIdx + 1U;
                    if (cn.sdoStepIdx == 0U) {
                        cn.sdoCycleLenOk = !aborted;
                    } else if (cn.sdoStepIdx == 1U && aborted) {
                        // 0x1600:00 locked -> skip RxPDO mapping steps 2..6, still attempt TxPDO 0x1A00 at step 7
                        cn.sdoRxMapOk = false;
                        nextStep      = 7U;
                    } else if ((cn.sdoStepIdx == 4U || cn.sdoStepIdx == 5U) && aborted) {
                        // 0x1600:01/02 mapping failed -> do not enable half-mapped 0x1600:00=2
                        cn.sdoRxMapOk = false;
                        nextStep      = 7U;
                    } else if (cn.sdoStepIdx == 6U) {
                        if (!aborted && cn.sdoRxMapOk) {
                            cn.compact6ByteRxPdo = true;
                        } else {
                            cn.sdoRxMapOk = false;
                        }
                    } else if (cn.sdoStepIdx == 7U && aborted) {
                        // 0x1A00:00 locked -> skip TxPDO mapping steps 8..12
                        cn.sdoTxMapOk = false;
                        nextStep      = cn.sdoStepCount;
                    } else if ((cn.sdoStepIdx == 9U || cn.sdoStepIdx == 10U) && aborted) {
                        // 0x1A00:01/02 mapping failed -> skip enabling broken 0x1A00:00
                        cn.sdoTxMapOk = false;
                        nextStep      = cn.sdoStepCount;
                    } else if (cn.sdoStepIdx == 11U && aborted) {
                        // Optional 0x603F ErrorCode not mappable -> map 2 entries (Statusword + ActualPos) at step 12
                        cn.txErrObjMapped = false;
                    } else if (cn.sdoStepIdx == 12U && aborted) {
                        cn.sdoTxMapOk = false;
                    }
                    // Note: aborts on 0x1400 / 0x1800 comm params (steps 2, 3, 8) are harmless if const/ro on CN!

                    cn.sdoStepIdx      = nextStep;
                    cn.asyncRetryTicks = 0;
                    if (cn.sdoStepIdx >= cn.sdoStepCount) {
                        char[96] sm = 0;
                        size_t sp = 0;
                        msgPutStr(sm, sp, "SDO done: 0x1006=");
                        msgPutStr(sm, sp, cn.sdoCycleLenOk ? "ok" : "err");
                        msgPutStr(sm, sp, " rx6B=");
                        msgPutStr(sm, sp, cn.compact6ByteRxPdo ? "ok" : "skip");
                        msgPutStr(sm, sp, " txMap=");
                        msgPutStr(sm, sp, cn.sdoTxMapOk ? (cn.txErrObjMapped ? "8B" : "6B") : "skip");
                        g_motion_diag_ring.enqueueNogc(DIAG_SEV_INFO, 0x1006, bridge.busSlice(), cn.nodeId, sm[0 .. sp]);
                        cn.bootStage = EplCnBootStage.SdoSeqAckFinal;
                    } else {
                        cn.bootStage = EplCnBootStage.SdoSendStep;
                    }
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
    /// `SoC` -> `25 us` SoC->PReq guard -> for each active CN: `PReq[i]` then wait for `PRes[i]` -> `SoA` + `ASnd`.
    void stepCycleNogc(MechShmLayout* shm, ulong nowNs, double jitterUs = 0.0) nothrow @nogc {
        cycleSeq++;
        relTimeUs += cycleUs;
        if (shm !is null) {
            ensureBusSlotsBoundNogc(shm, bridge, nowNs);
        }

        // Drain any ASnd replies delivered at the tail of the previous cycle's asynchronous phase
        drainAsyncFramesNonBlockingNogc();

        const bool hbExpired = isStudioHeartbeatExpiredNogc(shm, bridge, nowNs);
        if (hbExpired && !bridge.leaseTripped) {
            bridge.leaseTripped = true;
            bridge.bumpDisarmGen();
            for (uint i = 0; i < cnCount; ++i) {
                cns[i].seq.resetOnBusLoss();
                if (shm !is null) disarmAxisCommandsInShmNogc(shm, bridge.axes[i], nowNs);
            }
            g_motion_diag_ring.enqueueNogc(DIAG_SEV_WARN, FAULT_EPL_PRES_TIMEOUT,
                bridge.busSlice(), EPL_NODE_MN, "Studio engine_heartbeat_ns expired; holding EPL Controlword=0x0000");
        } else if (!hbExpired && bridge.leaseTripped) {
            bridge.leaseTripped = false;
        }

        // 1. Isochronous Phase Start: Multicast SoC (0x01)
        if (link.isOpen()) {
            const size_t socLen = eplBuildSocFrameNogc(txBuf[], link.localMac, relTimeUs, nowNs);
            if (socLen > 0) link.sendFrameNogc(txBuf[0 .. socLen]);
            // Give physical DSP/FPGA CNs >= 25 us after SoC to complete kDllCsWaitPreq ISR before PReq arrives
            if (!link.isLoopback) spinDelayUsNogc(25U);
        }

        // 2. Sequential Isochronous Polling (HUB COLLISION RULE):
        //    Never transmit PReq[i+1] until PRes[i] is received or pres_timeout_us expires!
        uint onlineCount    = 0U;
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

            DriveCommandInput cmd;
            if (shm !is null) cmd = readAxisCommandSnapshotNogc(shm, bridge.axes[i]);
            const bool actuationAllowed = isOp && isAxisActuationPermittedNogc(shm, bridge, cmd.manualLease, nowNs);

            if (!actuationAllowed) {
                rxPdo.controlword = 0x0000; // Safe Torque Off / Disable Voltage while disarmed or booting
                rxPdo.targetPos   = cn.lastFb.actualPos;
                cn.lastDout       = 0;
            } else {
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

            uint waitUs = presTimeoutUs;
            if (!link.isLoopback && cn.respTimeUs > 0) {
                const uint needed = cast(uint)cn.respTimeUs + 60U;
                if (needed > waitUs) waitUs = needed <= 350U ? needed : 350U;
            }

            const ushort rxPdoBytes = cn.compact6ByteRxPdo
                                        ? 6
                                        : (link.isLoopback ? cast(ushort)EplCia402RxPdo.sizeof : 0);
            const ubyte[6] dstMac = cn.macKnown ? cn.unicastMac : EPL_MC_ASND;
            const size_t preqLen = eplBuildPreqFrameNogc(
                txBuf[], dstMac, link.localMac, cn.nodeId, isOp, cn.rxPdoVersion, rxPdoBytes, rxPdo);
            bool gotPres = false;

            if (preqLen > 0 && link.sendFrameNogc(txBuf[0 .. preqLen])) {
                const ulong deadlineNs = monotonicNs() + cast(ulong)waitUs * 1_000UL;
                for (;;) {
                    const ptrdiff_t rn = link.recvFrameTimeoutNogc(rxBuf[], waitUs);
                    if (rn <= 0) break;
                    ParsedEplFrame pf;
                    if (eplParseInboundFrameNogc(rxBuf[0 .. cast(size_t)rn], pf)) {
                        if (pf.msgType == EPL_MSG_PRES && pf.srcNode == cn.nodeId) {
                            cn.unicastMac      = pf.srcMac;
                            cn.macKnown        = true;
                            cn.missedPres      = 0;
                            cn.rxPdoVersion    = pf.presPdoVersion;
                            cn.lastPresPdoSize = pf.presPdoSize;
                            memcpy(cn.lastPresHead8.ptr, pf.presHeadBytes.ptr, 8);
                            gotPres            = true;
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
                            recordCnNmtTransitionNogc(*cn, pf.presNmtStatus, true);

                            if (pf.presNmtStatus == EPL_NMT_CS_OPERATIONAL) {
                                if (!cn.online) {
                                    cn.online          = true;
                                    cn.everOperational = true;
                                    cn.latchedFault    = 0;
                                    bridge.bumpAxisBootGen(i);
                                }
                                cn.bootStage  = EplCnBootStage.Operational;
                                cn.missedPres = 0;
                            }
                            break;
                        } else if (pf.msgType == EPL_MSG_ASND) {
                            handleInboundAsndNogc(pf);
                        }
                    }
                    if (monotonicNs() >= deadlineNs) break;
                }
            }

            if (!gotPres && isOp) {
                cn.missedPres++;
                if (cn.missedPres >= maxMissedPres) {
                    const bool wasUp = cn.online || cn.everOperational;
                    cn.online          = false;
                    // Preserve configActivated across brief glitches unless ResetComm is needed later
                    cn.bootStage       = EplCnBootStage.NotActive;
                    cn.asyncRetryTicks = 0;
                    cn.bootWaitTicks   = 0;
                    cn.missedPres      = 0;
                    cn.seq.resetOnBusLoss();
                    cn.latchedFault    = FAULT_EPL_PRES_TIMEOUT; // 0xFF38
                    recordCnNmtTransitionNogc(*cn, EPL_NMT_CS_NOT_ACTIVE, false);
                    if (wasUp) {
                        cn.everOperational = false;
                        bridge.bumpAxisBootGen(i);
                        bridge.bumpDisarmGen();
                        g_motion_diag_ring.enqueueNogc(DIAG_SEV_ERROR, FAULT_EPL_PRES_TIMEOUT,
                            bridge.busSlice(), cn.nodeId, "EPL CN missed >= max_missed_pres PRes frames; latched 0xFF38");
                    }
                }
            }

            // Always publish live wire feedback when CN is OPERATIONAL, even if Studio PLC RUN lease is disarmed!
            if (cn.online) {
                onlineCount++;
                const ushort errOvr = cn.seq.handshakeFaultCode != 0 ? cn.seq.handshakeFaultCode : cn.latchedFault;
                writeAxisFeedbackNogc(shm, bridge, i, true, cn.lastFb, cn.lastDout, errOvr, nowNs);
            } else {
                writeAxisFeedbackNogc(shm, bridge, i, false, cn.lastFb, 0U, cn.latchedFault, nowNs);
            }
        }

        // 3. Asynchronous Phase: Multicast SoA (0x05) + 1 non-blocking ASnd boot/SDO step (round-robin)
        if (link.isOpen() && cnCount > 0) {
            if (!link.isLoopback) spinDelayUsNogc(15U);

            const uint idx = rrAsyncCursor % cnCount;
            rrAsyncCursor++;
            auto cn = &cns[idx];

            ubyte inviteSvc       = EPL_SVC_NONE;
            ubyte inviteTarget    = 0;
            bool  sendNmtCmd      = false;
            ubyte nmtCmdToSend    = 0;
            ubyte nmtCmdDstNode   = cn.nodeId;
            bool  sendSdoSeqFrame = false;
            ubyte sdoSeqRecvCon   = 0;
            ubyte sdoSeqSendCon   = 0;
            bool  sendSdoCmdStep  = false;

            final switch (cn.bootStage) {
                case EplCnBootStage.NotActive:
                    inviteSvc    = EPL_SVC_IDENT;
                    inviteTarget = cn.nodeId;
                    cn.asyncRetryTicks++;
                    // CRITICAL: NEVER send NMTResetNode / ResetComm shortly after NMTResetConfiguration,
                    // because ResetCommunication (0x29) / ResetNode (0x28) wipes 0x1006 + 0x1600/0x1A00 in OD!
                    // Only if the CN is completely silent for >= 5,000 cycles (5.0 s) do we issue one gentle
                    // NMTResetCommunication (0x29) and clear configActivated so SDO re-runs cleanly.
                    if (!link.isLoopback && (cn.asyncRetryTicks % 5_000U) == 0U) {
                        cn.configActivated   = false;
                        cn.compact6ByteRxPdo = false;
                        cn.resetConfCount    = 0;
                        sendNmtCmd           = true;
                        nmtCmdToSend         = EPL_NMT_CMD_RESET_COMM;
                        nmtCmdDstNode        = cn.macKnown ? cn.nodeId : EPL_NODE_BROADCAST;
                    }
                    break;
                case EplCnBootStage.PreOp1:
                    inviteSvc          = EPL_SVC_STATUS;
                    inviteTarget       = cn.nodeId;
                    sendNmtCmd         = true;
                    nmtCmdToSend       = EPL_NMT_CMD_ENTER_PRE_OP_2;
                    cn.bootStage       = EplCnBootStage.WaitPreOp2;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.WaitPreOp2:
                    inviteSvc    = EPL_SVC_STATUS;
                    inviteTarget = cn.nodeId;
                    cn.asyncRetryTicks++;
                    if (cn.nmtState == EPL_NMT_CS_PRE_OPERATIONAL_2 ||
                        cn.nmtState == EPL_NMT_CS_READY_TO_OPERATE ||
                        cn.nmtState == EPL_NMT_CS_OPERATIONAL) {
                        if (cn.configActivated) {
                            cn.bootStage       = EplCnBootStage.EnableReadyOp;
                            cn.asyncRetryTicks = 0;
                            cn.bootWaitTicks   = 0;
                        } else {
                            beginCnSdoConfigPhaseNogc(*cn);
                        }
                    } else if (cn.asyncRetryTicks > (link.isLoopback ? 15U : 100U)) {
                        cn.bootStage       = EplCnBootStage.PreOp1;
                        cn.asyncRetryTicks = 0;
                    }
                    break;
                case EplCnBootStage.SdoSeqSendInit:
                    inviteSvc          = EPL_SOA_UNSPEC_INVITE; // 0xFF!
                    inviteTarget       = cn.nodeId;
                    sendSdoSeqFrame    = true;
                    sdoSeqRecvCon      = EPL_SDO_SEQ_CON_NO_CON; // 0x00
                    sdoSeqSendCon      = EPL_SDO_SEQ_CON_INIT;   // 0x01
                    cn.bootStage       = EplCnBootStage.SdoSeqWaitAck;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.SdoSeqSendResp:
                    inviteSvc          = EPL_SOA_UNSPEC_INVITE; // 0xFF!
                    inviteTarget       = cn.nodeId;
                    sendSdoSeqFrame    = true;
                    sdoSeqRecvCon      = cast(ubyte)(cn.sdoPeerSeq | EPL_SDO_SEQ_CON_INIT); // (S | 0x01, sdoseq.c:926)
                    sdoSeqSendCon      = EPL_SDO_SEQ_CON_VALID; // 0x02
                    cn.bootStage       = EplCnBootStage.SdoSeqWaitValid;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.SdoSendStep:
                    inviteSvc          = EPL_SOA_UNSPEC_INVITE; // 0xFF!
                    inviteTarget       = cn.nodeId;
                    sendSdoCmdStep     = true;
                    cn.bootStage       = EplCnBootStage.SdoWaitStepAck;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.SdoSeqWaitAck:
                case EplCnBootStage.SdoSeqWaitValid:
                case EplCnBootStage.SdoWaitStepAck:
                    inviteSvc    = EPL_SOA_UNSPEC_INVITE; // 0xFF!
                    inviteTarget = cn.nodeId;
                    cn.asyncRetryTicks++;
                    cn.sdoBudgetTicks++;
                    if (cn.sdoBudgetTicks >= (link.isLoopback ? 80U : 2_000U)) {
                        g_motion_diag_ring.enqueueNogc(DIAG_SEV_WARN, 0x1006, bridge.busSlice(), cn.nodeId,
                            "SDO configuration budget elapsed; closing SDO sequence");
                        cn.bootStage       = EplCnBootStage.SdoSeqClose;
                        cn.asyncRetryTicks = 0;
                    } else if (cn.asyncRetryTicks > (link.isLoopback ? 15U : 250U)) {
                        cn.bootStage       = EplCnBootStage.SdoSeqSendInit;
                        cn.asyncRetryTicks = 0;
                    }
                    break;
                case EplCnBootStage.SdoSeqAckFinal:
                    // Acknowledge final CN SDO response so CN flushes its TX history buffer cleanly (sdocomclt.c:675)
                    sendSdoSeqFrame    = true;
                    sdoSeqRecvCon      = cast(ubyte)(cn.sdoPeerSeq | EPL_SDO_SEQ_CON_VALID);
                    sdoSeqSendCon      = cast(ubyte)(cn.sdoMySeq   | EPL_SDO_SEQ_CON_VALID);
                    cn.bootStage       = EplCnBootStage.SdoSeqClose;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.SdoSeqClose:
                    // Cleanly close SDO Sequence Layer connection (rcon=0, scon=0, cfmu.c:663)
                    sendSdoSeqFrame    = true;
                    sdoSeqRecvCon      = cast(ubyte)(cn.sdoPeerSeq & EPL_SDO_SEQ_NUM_MASK);
                    sdoSeqSendCon      = cast(ubyte)(cn.sdoMySeq   & EPL_SDO_SEQ_NUM_MASK);
                    cn.bootStage       = EplCnBootStage.SdoResetConf;
                    cn.asyncRetryTicks = 0;
                    break;
                case EplCnBootStage.SdoResetConf:
                    cn.configActivated = true;
                    cn.asyncRetryTicks = 0;
                    // Rate-limit & cap NMTResetConfiguration (0x2A) so MN can NEVER spam OD rebuilds in a loop!
                    const bool cooldownOk = (cn.resetConfCount == 0U) ||
                                            (cycleSeq > cn.lastResetConfCycle && (cycleSeq - cn.lastResetConfCycle) >= 5_000UL);
                    if (cn.resetConfCount < 2U && cooldownOk) {
                        sendNmtCmd            = true;
                        nmtCmdToSend          = EPL_NMT_CMD_RESET_CONFIG;
                        nmtCmdDstNode         = cn.nodeId;
                        cn.resetConfCount++;
                        cn.lastResetConfCycle = cycleSeq;
                        cn.bootStage          = EplCnBootStage.WaitResetConf;
                    } else {
                        cn.bootStage     = EplCnBootStage.EnableReadyOp;
                        cn.bootWaitTicks = 0;
                    }
                    break;
                case EplCnBootStage.WaitResetConf:
                    // Quiet window (no IdentRequest/NMT commands) while CN completes GS_RESET_CONFIGURATION
                    cn.asyncRetryTicks++;
                    if (cn.asyncRetryTicks >= (link.isLoopback ? 6U : 80U)) {
                        cn.nmtState        = EPL_NMT_CS_NOT_ACTIVE;
                        cn.bootStage       = EplCnBootStage.NotActive;
                        cn.asyncRetryTicks = 0;
                    }
                    break;
                case EplCnBootStage.EnableReadyOp:
                    inviteSvc          = EPL_SVC_STATUS;
                    inviteTarget       = cn.nodeId;
                    sendNmtCmd         = true;
                    nmtCmdToSend       = EPL_NMT_CMD_ENABLE_READY_OP;
                    cn.missedPres      = 0;
                    cn.bootStage       = EplCnBootStage.WaitReadyToOp;
                    cn.asyncRetryTicks = 0;
                    cn.bootWaitTicks   = 0;
                    break;
                case EplCnBootStage.WaitReadyToOp:
                    cn.bootWaitTicks++;
                    inviteSvc    = EPL_SVC_STATUS;
                    inviteTarget = cn.nodeId;
                    if (cn.nmtState == EPL_NMT_CS_READY_TO_OPERATE || cn.nmtState == EPL_NMT_CS_OPERATIONAL) {
                        if (cn.asyncRetryTicks == 0U || (cn.asyncRetryTicks % 25U) == 0U) {
                            sendNmtCmd   = true;
                            nmtCmdToSend = EPL_NMT_CMD_START_NODE;
                        }
                        cn.asyncRetryTicks++;
                    } else {
                        cn.asyncRetryTicks++;
                        if ((cn.asyncRetryTicks % 40U) == 0U) {
                            sendNmtCmd   = true;
                            nmtCmdToSend = EPL_NMT_CMD_ENABLE_READY_OP;
                        }
                    }
                    if (cn.bootWaitTicks > (link.isLoopback ? 200U : 1_500U)) {
                        cn.bootStage       = EplCnBootStage.NotActive;
                        cn.asyncRetryTicks = 0;
                        cn.bootWaitTicks   = 0;
                    }
                    break;
                case EplCnBootStage.Operational:
                    inviteSvc    = EPL_SVC_STATUS;
                    inviteTarget = cn.nodeId;
                    break;
            }

            const size_t soaLen = eplBuildSoaFrameNogc(txBuf[], link.localMac, inviteSvc, inviteTarget);
            if (soaLen > 0) link.sendFrameNogc(txBuf[0 .. soaLen]);

            const ubyte[6] dstMac = cn.macKnown ? cn.unicastMac : EPL_MC_ASND;
            if (sendNmtCmd) {
                const size_t cmdLen = eplBuildAsndNmtCmdNogc(txBuf[], dstMac, link.localMac, nmtCmdDstNode, nmtCmdToSend);
                if (cmdLen > 0) link.sendFrameNogc(txBuf[0 .. cmdLen]);
            } else if (sendSdoSeqFrame) {
                const size_t seqLen = eplBuildAsndSdoSeqOnlyNogc(
                    txBuf[], dstMac, link.localMac, cn.nodeId, EPL_NODE_MN, sdoSeqRecvCon, sdoSeqSendCon);
                if (seqLen > 0) link.sendFrameNogc(txBuf[0 .. seqLen]);
            } else if (sendSdoCmdStep) {
                const auto entry = buildCnSdoStepNogc(cn.sdoStepIdx, cycleUs, cn.txErrObjMapped);
                if (entry.dataBytes > 0) {
                    cn.sdoTransId++;
                    if (cn.sdoTransId == 0) cn.sdoTransId = 1;
                    cn.sdoMySeq = cast(ubyte)((cn.sdoMySeq + 4U) & EPL_SDO_SEQ_NUM_MASK);
                    const ubyte recvCon = cast(ubyte)(cn.sdoPeerSeq | EPL_SDO_SEQ_CON_VALID);
                    const ubyte sendCon = cast(ubyte)(cn.sdoMySeq   | EPL_SDO_SEQ_CON_VALID);
                    const size_t sdoLen = eplBuildAsndSdoWriteNogc(
                        txBuf[], dstMac, link.localMac, cn.nodeId, EPL_NODE_MN,
                        recvCon, sendCon, cn.sdoTransId, 0x00,
                        entry.index, entry.subIndex, entry.dataBytes, entry.value);
                    if (sdoLen > 0) link.sendFrameNogc(txBuf[0 .. sdoLen]);
                }
            }
        }

        const bool allHealthy = (cnCount > 0 && onlineCount == cnCount);
        writeBusHealthNogc(shm, bridge, cast(long)cycleSeq, allHealthy, onlineCount, cnCount, presValidCount, jitterUs, nowNs);
    }
}

/// Simulated 4-CN Baldor/ABB MicroFlex e100 Daisy-Chained Repeating Hub over `socketpair` (`--selftest`).
/// Implements EPSG DS 301 CN NMT transitions (`0x00 -> 0x1D -> 0x5D -> 0x6D -> 0xFD`), 4-way SDO Sequence Layer
/// handshake (`InitReq -> InitAck -> InitResp -> InitValid -> WriteByIndex`), `UnspecifiedInvite = 0xFF`,
/// and the sequential hub collision check.
struct SimMicroFlexE100Node {
    ubyte               nodeId              = 1;
    ubyte[6]            mac                 = [0x02, 0xAB, 0xB0, 0x00, 0x01, 0x01];
    bool                cablePlugged        = true;
    ubyte               nmtState            = EPL_NMT_CS_NOT_ACTIVE;
    uint                configuredCycleUs   = 0;
    bool                pendingSdoInitAck   = false;
    bool                pendingSdoInitValid = false;
    bool                pendingSdoCmdAck    = false;
    ubyte               sdoServerSeq        = 0;
    ubyte               pendingSdoTid       = 0;
    ubyte               pendingClientSeq    = 0;
    SimCia402DrivePlant plant;
}

struct SimPowerlinkHub {
    int   hubFd         = -1;
    uint  cnCount       = 0;
    ulong hubCollisions = 0;
    SimMicroFlexE100Node[MOTION_MAX_AXES] nodes;
    ubyte[1536] rxBuf = 0;
    ubyte[1536] txBuf = 0;

    void initialize(int fd, const(ubyte)[] nodeIds) nothrow @nogc {
        hubFd         = fd;
        cnCount       = nodeIds.length <= MOTION_MAX_AXES ? cast(uint)nodeIds.length : cast(uint)MOTION_MAX_AXES;
        hubCollisions = 0;
        for (uint i = 0; i < cnCount; ++i) {
            nodes[i]              = SimMicroFlexE100Node.init;
            nodes[i].nodeId       = nodeIds[i];
            nodes[i].mac[5]       = nodeIds[i];
            nodes[i].cablePlugged = true;
            nodes[i].nmtState     = EPL_NMT_CS_NOT_ACTIVE;
            nodes[i].plant.digitalInputs = (1U << 2);
        }
    }

    void setCnCablePlugged(uint cnIdx, bool plugged) nothrow @nogc {
        if (cnIdx >= cnCount) return;
        nodes[cnIdx].cablePlugged = plugged;
        if (!plugged) {
            nodes[cnIdx].nmtState           = EPL_NMT_CS_NOT_ACTIVE;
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
                for (uint i = 0; i < cnCount; ++i) {
                    if (nodes[i].cablePlugged && nodes[i].nmtState == EPL_NMT_CS_NOT_ACTIVE) {
                        nodes[i].nmtState = EPL_NMT_CS_PRE_OPERATIONAL_1;
                    }
                }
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
                if (preqHdr.sizeLe < EplCia402RxPdo.sizeof) continue;

                EplCia402RxPdo rxPdo;
                memcpy(&rxPdo, rxBuf.ptr + EplFramePrefix.sizeof + EplPreqHeader.sizeof, EplCia402RxPdo.sizeof);

                Cia402WireIn txIn = Cia402WireIn.init;
                if (nd.nmtState == EPL_NMT_CS_OPERATIONAL && (preqHdr.flag1 & EPL_PDO_FLAG_RD) != 0) {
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

                ubyte[64] peekBuf = void;
                const auto nextQueued = recv(hubFd, peekBuf.ptr, peekBuf.length, MSG_DONTWAIT | 0x02 /* MSG_PEEK */);
                if (nextQueued >= cast(ptrdiff_t)EplFramePrefix.sizeof) {
                    const auto nextPfx = cast(const(EplFramePrefix)*)peekBuf.ptr;
                    if (nextPfx.etherTypeBe == bswap16Epl(ETHERTYPE_POWERLINK) && nextPfx.msgType == EPL_MSG_PREQ) {
                        hubCollisions++;
                    }
                }

                enum size_t PRES_RAW = EplFramePrefix.sizeof + EplPresHeader.sizeof + EplCia402TxPdo.sizeof;
                memset(txBuf.ptr, 0, 64);
                auto opfx = cast(EplFramePrefix*)txBuf.ptr;
                opfx.dstMac      = EPL_MC_PRES;
                opfx.srcMac      = nd.mac;
                opfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
                opfx.msgType     = EPL_MSG_PRES;
                opfx.dstNode     = EPL_NODE_BROADCAST;
                opfx.srcNode     = nd.nodeId;

                auto ohdr = cast(EplPresHeader*)(txBuf.ptr + EplFramePrefix.sizeof);
                ohdr.nmtStatus  = nd.nmtState;
                ohdr.flag1      = nd.nmtState == EPL_NMT_CS_OPERATIONAL ? EPL_PDO_FLAG_RD : 0;
                ohdr.flag2      = 0;
                ohdr.pdoVersion = 0;
                ohdr.reserved2  = 0;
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
                    if (nd.nmtState == EPL_NMT_CS_NOT_ACTIVE) {
                        nd.nmtState = EPL_NMT_CS_PRE_OPERATIONAL_1;
                    }
                    enum size_t ID_RAW = 176;
                    memset(txBuf.ptr, 0, ID_RAW);
                    auto opfx = cast(EplFramePrefix*)txBuf.ptr;
                    opfx.dstMac      = EPL_MC_ASND;
                    opfx.srcMac      = nd.mac;
                    opfx.etherTypeBe = bswap16Epl(ETHERTYPE_POWERLINK);
                    opfx.msgType     = EPL_MSG_ASND;
                    opfx.dstNode     = EPL_NODE_MN;
                    opfx.srcNode     = nd.nodeId;

                    auto idr = cast(EplAsndIdentResponse*)(txBuf.ptr + EplFramePrefix.sizeof);
                    idr.serviceId               = EPL_SVC_IDENT;
                    idr.nmtStatus               = nd.nmtState;
                    idr.powerlinkProfileVersion = 0x20;
                    idr.mtuLe                   = 300;
                    idr.pollInSizeLe            = EplCia402RxPdo.sizeof;
                    idr.pollOutSizeLe           = EplCia402TxPdo.sizeof;
                    idr.responseTimeNsLe        = 12_000;
                    idr.deviceTypeLe            = 0x0002_0192U;
                    idr.vendorIdLe              = 0x0000_03DBU;
                    idr.productCodeLe           = 0x0000_0025U;
                    idr.revisionNoLe            = 0x0002_0001U;
                    idr.serialNoLe              = 0x1000_0000U + nd.nodeId;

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
                } else if (soa.reqServiceId == EPL_SOA_UNSPEC_INVITE) {
                    if (nd.pendingSdoInitAck) {
                        nd.pendingSdoInitAck = false;
                        const size_t wireLen = eplBuildAsndSdoSeqOnlyNogc(
                            txBuf[], EPL_MC_ASND, nd.mac, EPL_NODE_MN, nd.nodeId,
                            EPL_SDO_SEQ_CON_INIT, EPL_SDO_SEQ_CON_INIT);
                        if (wireLen > 0) link.sendFrameNogc(txBuf[0 .. wireLen]);
                    } else if (nd.pendingSdoInitValid) {
                        nd.pendingSdoInitValid = false;
                        nd.sdoServerSeq        = 0;
                        const size_t wireLen = eplBuildAsndSdoSeqOnlyNogc(
                            txBuf[], EPL_MC_ASND, nd.mac, EPL_NODE_MN, nd.nodeId,
                            EPL_SDO_SEQ_CON_VALID, EPL_SDO_SEQ_CON_VALID);
                        if (wireLen > 0) link.sendFrameNogc(txBuf[0 .. wireLen]);
                    } else if (nd.pendingSdoCmdAck) {
                        nd.pendingSdoCmdAck = false;
                        nd.sdoServerSeq     = cast(ubyte)((nd.sdoServerSeq + 4U) & EPL_SDO_SEQ_NUM_MASK);
                        const ubyte rcon = cast(ubyte)(nd.pendingClientSeq | EPL_SDO_SEQ_CON_VALID);
                        const ubyte scon = cast(ubyte)(nd.sdoServerSeq     | EPL_SDO_SEQ_CON_VALID);
                        const size_t wireLen = eplBuildAsndSdoWriteNogc(
                            txBuf[], EPL_MC_ASND, nd.mac, EPL_NODE_MN, nd.nodeId,
                            rcon, scon, nd.pendingSdoTid, EPL_SDO_FLAG_RESPONSE,
                            0x1006, 0, 4, 0);
                        if (wireLen > 0) link.sendFrameNogc(txBuf[0 .. wireLen]);
                    }
                }
            } else if (pfx.msgType == EPL_MSG_ASND) {
                const size_t plOff = EplFramePrefix.sizeof;
                if (cast(size_t)rn < plOff + 5) continue;
                const ubyte svc = rxBuf[plOff];
                if (svc == EPL_SVC_NMT_COMMAND && cast(size_t)rn >= plOff + EplAsndNmtCommand.sizeof) {
                    const auto cmd = cast(const(EplAsndNmtCommand)*)(rxBuf.ptr + plOff);
                    for (uint i = 0; i < cnCount; ++i) {
                        if (!nodes[i].cablePlugged) continue;
                        if (pfx.dstNode != EPL_NODE_BROADCAST && nodes[i].nodeId != pfx.dstNode) continue;
                        if (cmd.nmtCmdId == EPL_NMT_CMD_ENTER_PRE_OP_2)       nodes[i].nmtState = EPL_NMT_CS_PRE_OPERATIONAL_2;
                        else if (cmd.nmtCmdId == EPL_NMT_CMD_ENABLE_READY_OP) nodes[i].nmtState = EPL_NMT_CS_READY_TO_OPERATE;
                        else if (cmd.nmtCmdId == EPL_NMT_CMD_START_NODE)      nodes[i].nmtState = EPL_NMT_CS_OPERATIONAL;
                        else if (cmd.nmtCmdId == EPL_NMT_CMD_STOP_NODE)       nodes[i].nmtState = EPL_NMT_CS_STOPPED;
                        else if (cmd.nmtCmdId == EPL_NMT_CMD_RESET_NODE ||
                                 cmd.nmtCmdId == EPL_NMT_CMD_RESET_COMM ||
                                 cmd.nmtCmdId == EPL_NMT_CMD_RESET_CONFIG ||
                                 cmd.nmtCmdId == EPL_NMT_CMD_SW_RESET)        nodes[i].nmtState = EPL_NMT_CS_NOT_ACTIVE;
                    }
                } else if (svc == EPL_SVC_SDO && cast(size_t)rn >= plOff + EplAsndSdoSeqHeader.sizeof) {
                    const int idx = findNodeIdx(pfx.dstNode);
                    if (idx >= 0 && nodes[idx].cablePlugged) {
                        const auto seq = cast(const(EplAsndSdoSeqHeader)*)(rxBuf.ptr + plOff);
                        const ubyte rcon = seq.recvSeqNumCon & EPL_SDO_SEQ_CON_MASK;
                        const ubyte scon = seq.sendSeqNumCon & EPL_SDO_SEQ_CON_MASK;
                        const size_t sdoRem = cast(size_t)rn - plOff - EplAsndSdoSeqHeader.sizeof;
                        if (rcon == EPL_SDO_SEQ_CON_NO_CON && scon == EPL_SDO_SEQ_CON_INIT) {
                            nodes[idx].pendingSdoInitAck = true;
                        } else if (rcon == EPL_SDO_SEQ_CON_INIT && scon == EPL_SDO_SEQ_CON_VALID) {
                            nodes[idx].pendingSdoInitValid = true;
                        } else if (scon == EPL_SDO_SEQ_CON_VALID && sdoRem >= EplAsndSdoComHeader.sizeof + EplSdoWriteByIndexSubHdr.sizeof + 4) {
                            const auto com = cast(const(EplAsndSdoComHeader)*)(rxBuf.ptr + plOff + EplAsndSdoSeqHeader.sizeof);
                            const auto sub = cast(const(EplSdoWriteByIndexSubHdr)*)(rxBuf.ptr + plOff + EplAsndSdoSeqHeader.sizeof + EplAsndSdoComHeader.sizeof);
                            if (com.sdoCmdId == EPL_SDO_CMD_WRITE_BY_INDEX) {
                                if (sub.indexLe == 0x1006) {
                                    nodes[idx].configuredCycleUs = cast(uint)readLe32SignedEpl(
                                        rxBuf.ptr + plOff + EplAsndSdoSeqHeader.sizeof + EplAsndSdoComHeader.sizeof + EplSdoWriteByIndexSubHdr.sizeof);
                                }
                                nodes[idx].pendingSdoTid    = com.transId;
                                nodes[idx].pendingClientSeq = cast(ubyte)(seq.sendSeqNumCon & EPL_SDO_SEQ_NUM_MASK);
                                nodes[idx].pendingSdoCmdAck = true;
                            }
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
