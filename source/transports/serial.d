module transports.serial;

import core.atomic : atomicLoad, atomicStore, pause, MemoryOrder;
import core.stdc.errno : errno, EAGAIN, EWOULDBLOCK, EINTR;
import core.stdc.string : memcpy, memset;
import core.sys.posix.fcntl : open, fcntl, O_RDWR, O_NOCTTY, O_NONBLOCK, F_GETFL, F_SETFL;
import core.sys.linux.termios : B57600, B115200;
import core.sys.posix.termios : termios, tcgetattr, tcsetattr, tcflush, cfsetispeed, cfsetospeed,
    TCSANOW, TCIOFLUSH, CS8, CSIZE, CSTOPB, PARENB, CLOCAL, CREAD,
    ICANON, ECHO, ECHOE, ISIG, IXON, IXOFF, IXANY, ICRNL, INLCR, OPOST,
    B9600, B19200, B38400, speed_t;
import core.sys.posix.time : clock_gettime, CLOCK_MONOTONIC, timespec;
import core.sys.posix.unistd : close, read, write;
import core.sys.posix.pthread : pthread_t, pthread_create, pthread_join;

import mech.abi.shm : MechShmLayout, LINUX_O_CLOEXEC;
import mech.abi.motion : MOTION_MAX_AXES, MOTION_BUS_RS485;
import core.cia402;
import core.raw_link : monotonicNs, elapsedNsWrapSafe;
import core.shm_bridge;

private extern(C) int clock_nanosleep(int clock_id, int flags, const(timespec)* rqtp, timespec* rmtp) nothrow @nogc;
private extern(C) int posix_openpt(int flags) nothrow @nogc;
private extern(C) int grantpt(int fd) nothrow @nogc;
private extern(C) int unlockpt(int fd) nothrow @nogc;
private extern(C) int ptsname_r(int fd, char* buf, size_t buflen) nothrow @nogc;

private enum int LINUX_TIMER_ABSTIME = 1;
private enum uint LINUX_CRTSCTS      = 0x8000_0000U; // octal 020000000000 on x86_64/aarch64

enum SerialWireProfile : ubyte {
    BaldorHcp = 0, // Baldor Host Comms Protocol (MicroFlex FMH2A, Flex+Drive II, MintDrive II)
    ModbusRtu = 1, // Binary CRC-16 FC 0x03 / 0x06 / 0x10 (big-endian Baldor/ABB default + little-endian)
    AsciiLine = 2  // Fixed-buffer \r / \r\n generic RS-232 servo indexer
}

enum uint BALDOR_PRESET_FMH2A_BAUD = 57_600U;
enum uint BALDOR_PRESET_MINT_BAUD  = 19_200U;

private speed_t mapBaudToSpeedNogc(uint baud) nothrow @nogc pure {
    switch (baud) {
        case 9_600:   return B9600;
        case 19_200:  return B19200;
        case 38_400:  return B38400;
        case 57_600:  return B57600;
        case 115_200: return B115200;
        default:      return B57600;
    }
}

/// Configure an open serial/PTY descriptor in raw 8N1 non-blocking mode (`@nogc nothrow`).
bool configureSerialTermiosNogc(int fd, uint baudRate, bool hwFlowCrtscts) nothrow @nogc {
    if (fd < 0) return false;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    termios tio;
    if (tcgetattr(fd, &tio) != 0) return false;

    tio.c_iflag &= ~(cast(uint)(IXON | IXOFF | IXANY | ICRNL | INLCR));
    tio.c_oflag &= ~(cast(uint)OPOST);
    tio.c_lflag &= ~(cast(uint)(ICANON | ECHO | ECHOE | ISIG));
    tio.c_cflag &= ~(cast(uint)(CSIZE | CSTOPB | PARENB | LINUX_CRTSCTS));
    tio.c_cflag |= cast(uint)(CS8 | CLOCAL | CREAD);
    if (hwFlowCrtscts) {
        tio.c_cflag |= LINUX_CRTSCTS;
    }
    tio.c_cc[6 /* VMIN */]  = 0;
    tio.c_cc[5 /* VTIME */] = 0;

    const speed_t sp = mapBaudToSpeedNogc(baudRate);
    cfsetispeed(&tio, sp);
    cfsetospeed(&tio, sp);
    if (tcsetattr(fd, TCSANOW, &tio) != 0) return false;
    tcflush(fd, TCIOFLUSH);
    return true;
}

/// Open a live POSIX serial device (`/dev/ttyS*` or `/dev/ttyUSB*`) in non-blocking raw mode.
int openSerialDeviceNogc(const(char)[] devPath, uint baudRate, bool hwFlowCrtscts) nothrow @nogc {
    if (devPath.length == 0 || devPath.length >= 127) return -1;
    char[128] pathZ = 0;
    for (size_t i = 0; i < devPath.length; ++i) pathZ[i] = devPath[i];
    pathZ[devPath.length] = 0;

    int fd = open(pathZ.ptr, O_RDWR | O_NOCTTY | O_NONBLOCK | LINUX_O_CLOEXEC);
    if (fd < 0) return -1;
    if (!configureSerialTermiosNogc(fd, baudRate, hwFlowCrtscts)) {
        close(fd);
        return -1;
    }
    return fd;
}

/// Open a rootless POSIX pseudo-terminal pair (`posix_openpt` / `openpty` equivalent) for selftests.
bool openPtyLoopbackPairNogc(uint baudRate, out int masterFd, out int slaveFd) nothrow @nogc {
    masterFd = -1;
    slaveFd  = -1;
    int mfd = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (mfd < 0) return false;
    if (grantpt(mfd) != 0 || unlockpt(mfd) != 0) {
        close(mfd);
        return false;
    }
    char[128] slaveName = 0;
    if (ptsname_r(mfd, slaveName.ptr, slaveName.length - 1) != 0) {
        close(mfd);
        return false;
    }
    int sfd = open(slaveName.ptr, O_RDWR | O_NOCTTY | O_NONBLOCK | LINUX_O_CLOEXEC);
    if (sfd < 0) {
        close(mfd);
        return false;
    }
    configureSerialTermiosNogc(mfd, baudRate, false);
    configureSerialTermiosNogc(sfd, baudRate, false);
    masterFd = mfd;
    slaveFd  = sfd;
    return true;
}

private bool writeAllNonBlockingNogc(int fd, const(ubyte)[] data) nothrow @nogc {
    if (fd < 0 || data.length == 0) return false;
    size_t sent = 0;
    const ulong deadlineNs = monotonicNs() + 2_000_000UL; // <= 2 ms bounded write guard
    while (sent < data.length) {
        const auto n = write(fd, data.ptr + sent, data.length - sent);
        if (n > 0) {
            sent += cast(size_t)n;
            continue;
        }
        const int e = errno;
        if (e == EINTR) continue;
        if ((e == EAGAIN || e == EWOULDBLOCK) && monotonicNs() < deadlineNs) {
            pause();
            continue;
        }
        return false;
    }
    return true;
}

private void drainInputBufferNogc(int fd) nothrow @nogc {
    if (fd < 0) return;
    ubyte[128] tmp = void;
    for (uint i = 0; i < 8U; ++i) {
        if (read(fd, tmp.ptr, tmp.length) <= 0) break;
    }
}

// ============================================================================
// Formatting & Checksum Primitives (100% @nogc nothrow pure, zero sscanf/snprintf)
// ============================================================================

private char nibbleToHexChar(ubyte nib) nothrow @nogc pure {
    const ubyte v = nib & 0x0FU;
    return v < 10 ? cast(char)('0' + v) : cast(char)('A' + (v - 10));
}

private int hexCharToNibble(char c) nothrow @nogc pure {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    return -1;
}

private void appendHexU8(ubyte[] buf, ref size_t p, ubyte v) nothrow @nogc pure {
    if (p + 2 > buf.length) return;
    buf[p++] = cast(ubyte)nibbleToHexChar(cast(ubyte)(v >> 4));
    buf[p++] = cast(ubyte)nibbleToHexChar(cast(ubyte)(v & 0x0FU));
}

private void appendHexU16(ubyte[] buf, ref size_t p, ushort v) nothrow @nogc pure {
    appendHexU8(buf, p, cast(ubyte)((v >> 8) & 0xFFU));
    appendHexU8(buf, p, cast(ubyte)(v & 0xFFU));
}

private void appendSignedDec(ubyte[] buf, ref size_t p, int val) nothrow @nogc pure {
    if (p + 12 > buf.length) return;
    long v = val;
    if (v < 0) {
        buf[p++] = '-';
        v = -v;
    }
    if (v == 0) {
        buf[p++] = '0';
        return;
    }
    char[16] rev = 0;
    size_t rp = 0;
    while (v > 0 && rp < rev.length) {
        rev[rp++] = cast(char)('0' + (v % 10));
        v /= 10;
    }
    while (rp > 0) {
        buf[p++] = cast(ubyte)rev[--rp];
    }
}

private bool parseHexFieldNogc(const(ubyte)[] s, out uint val) nothrow @nogc pure {
    val = 0;
    if (s.length == 0 || s.length > 8) return false;
    uint acc = 0;
    foreach (b; s) {
        const int n = hexCharToNibble(cast(char)b);
        if (n < 0) return false;
        acc = (acc << 4) | cast(uint)n;
    }
    val = acc;
    return true;
}

private bool parseSignedDecFieldNogc(const(ubyte)[] s, out int val) nothrow @nogc pure {
    val = 0;
    if (s.length == 0 || s.length > 12) return false;
    size_t idx = 0;
    bool neg = false;
    if (s[0] == '-') {
        neg = true;
        idx = 1;
    } else if (s[0] == '+') {
        idx = 1;
    }
    if (idx >= s.length) return false;
    long acc = 0;
    for (; idx < s.length; ++idx) {
        const ubyte c = s[idx];
        if (c < '0' || c > '9') return false;
        acc = acc * 10 + (c - '0');
        if (acc > 2_147_483_648L) return false;
    }
    const long signedVal = neg ? -acc : acc;
    if (signedVal < int.min || signedVal > int.max) return false;
    val = cast(int)signedVal;
    return true;
}

/// Standard `CRC-16/MODBUS` (`0xA001` reflected polynomial, init `0xFFFF`).
ushort modbusCrc16Nogc(const(ubyte)[] data) nothrow @nogc pure {
    ushort crc = 0xFFFFU;
    foreach (b; data) {
        crc ^= cast(ushort)b;
        for (uint bit = 0; bit < 8U; ++bit) {
            if ((crc & 1U) != 0) crc = cast(ushort)((crc >> 1) ^ 0xA001U);
            else                 crc = cast(ushort)(crc >> 1);
        }
    }
    return crc;
}

// ============================================================================
// Profile 1: Baldor Host Comms Protocol (`baldor_hcp` — HCP/HCP2 Checksummed)
// Frame: `:W<node2>,<cw4>,<pos>,<vel>,<dout2>,<wd2>*<xor2>\r`
// Reply: `:R<node2>,<sw4>,<pos>,<vel>,<trq>,<err4>,<din4>,<wd2>*<xor2>\r`
// ============================================================================

private ubyte hcpComputeXorNogc(const(ubyte)[] bodyWithoutColonAndStar) nothrow @nogc pure {
    ubyte x = 0;
    foreach (b; bodyWithoutColonAndStar) x ^= b;
    return x;
}

size_t baldorHcpBuildPollFrameNogc(
    ubyte[] outBuf,
    ubyte nodeAddr,
    const ref Cia402WireOut cmd,
    ubyte watchdogSeq
) nothrow @nogc pure {
    if (outBuf.length < 96) return 0;
    size_t p = 0;
    outBuf[p++] = ':';
    outBuf[p++] = 'W';
    appendHexU8(outBuf, p, nodeAddr);
    outBuf[p++] = ',';
    appendHexU16(outBuf, p, cmd.controlword);
    outBuf[p++] = ',';
    appendSignedDec(outBuf, p, cmd.targetPos);
    outBuf[p++] = ',';
    const int effVel = cmd.modeOfOp == 3 /* PV */ ? cmd.targetVel : cast(int)cmd.profileVel;
    appendSignedDec(outBuf, p, effVel);
    outBuf[p++] = ',';
    appendHexU8(outBuf, p, cast(ubyte)(cmd.digitalOut & 0xFFU));
    outBuf[p++] = ',';
    appendHexU8(outBuf, p, watchdogSeq);

    const ubyte csum = hcpComputeXorNogc(outBuf[1 .. p]);
    outBuf[p++] = '*';
    appendHexU8(outBuf, p, csum);
    outBuf[p++] = '\r';
    return p;
}

size_t baldorHcpBuildReplyFrameNogc(
    ubyte[] outBuf,
    ubyte nodeAddr,
    const ref Cia402WireIn fb,
    ubyte watchdogEcho
) nothrow @nogc pure {
    if (outBuf.length < 96) return 0;
    size_t p = 0;
    outBuf[p++] = ':';
    outBuf[p++] = 'R';
    appendHexU8(outBuf, p, nodeAddr);
    outBuf[p++] = ',';
    appendHexU16(outBuf, p, fb.statusword);
    outBuf[p++] = ',';
    appendSignedDec(outBuf, p, fb.actualPos);
    outBuf[p++] = ',';
    appendSignedDec(outBuf, p, fb.actualVel);
    outBuf[p++] = ',';
    appendSignedDec(outBuf, p, fb.actualTorque);
    outBuf[p++] = ',';
    appendHexU16(outBuf, p, fb.errorCode);
    outBuf[p++] = ',';
    appendHexU16(outBuf, p, cast(ushort)(fb.digitalInputs & 0xFFFFU));
    outBuf[p++] = ',';
    appendHexU8(outBuf, p, watchdogEcho);

    const ubyte csum = hcpComputeXorNogc(outBuf[1 .. p]);
    outBuf[p++] = '*';
    appendHexU8(outBuf, p, csum);
    outBuf[p++] = '\r';
    return p;
}

/// Strictly validate & parse an inbound Baldor HCP reply frame (`@nogc nothrow pure`).
bool baldorHcpParseReplyNogc(
    const(ubyte)[] rawLine,
    ubyte expectedNode,
    ubyte expectedWdSeq,
    out Cia402WireIn outFb
) nothrow @nogc pure {
    outFb = Cia402WireIn.init;
    size_t len = rawLine.length;
    while (len > 0 && (rawLine[len - 1] == '\r' || rawLine[len - 1] == '\n')) len--;
    if (len < 16 || len > 120) return false;
    const auto s = rawLine[0 .. len];
    if (s[0] != ':' || s[1] != 'R') return false;
    if (s[len - 3] != '*') return false;

    uint rxCsum = 0;
    if (!parseHexFieldNogc(s[len - 2 .. len], rxCsum)) return false;
    const ubyte calcCsum = hcpComputeXorNogc(s[1 .. len - 3]);
    if (cast(ubyte)rxCsum != calcCsum) return false;

    // Split payload `s[2 .. len - 3]` into exactly 8 comma-separated tokens
    const auto body = s[2 .. len - 3];
    size_t[8] starts;
    size_t[8] ends;
    size_t tokCnt = 0;
    size_t curStart = 0;
    for (size_t i = 0; i <= body.length; ++i) {
        if (i == body.length || body[i] == ',') {
            if (tokCnt >= 8) return false;
            starts[tokCnt] = curStart;
            ends[tokCnt]   = i;
            tokCnt++;
            curStart = i + 1;
        }
    }
    if (tokCnt != 8) return false;

    uint nodeVal = 0, swVal = 0, errVal = 0, dinVal = 0, wdVal = 0;
    int posVal = 0, velVal = 0, trqVal = 0;
    if (!parseHexFieldNogc(body[starts[0] .. ends[0]], nodeVal))      return false;
    if (nodeVal != expectedNode)                                      return false;
    if (!parseHexFieldNogc(body[starts[1] .. ends[1]], swVal))        return false;
    if (!parseSignedDecFieldNogc(body[starts[2] .. ends[2]], posVal)) return false;
    if (!parseSignedDecFieldNogc(body[starts[3] .. ends[3]], velVal)) return false;
    if (!parseSignedDecFieldNogc(body[starts[4] .. ends[4]], trqVal)) return false;
    if (!parseHexFieldNogc(body[starts[5] .. ends[5]], errVal))       return false;
    if (!parseHexFieldNogc(body[starts[6] .. ends[6]], dinVal))       return false;
    if (!parseHexFieldNogc(body[starts[7] .. ends[7]], wdVal))        return false;
    if (cast(ubyte)wdVal != expectedWdSeq)                            return false;

    outFb.statusword    = cast(ushort)(swVal & 0xFFFFU);
    outFb.errorCode     = cast(ushort)(errVal & 0xFFFFU);
    outFb.actualPos     = posVal;
    outFb.actualVel     = velVal;
    outFb.actualTorque  = (trqVal < short.min) ? short.min : (trqVal > short.max ? short.max : cast(short)trqVal);
    outFb.modeDisp      = 1;
    outFb.digitalInputs = dinVal;
    return true;
}

// ============================================================================
// Profile 2: Binary `modbus_rtu` (`FC 0x03`, `0x06`, `0x10` + Endian Ordering)
// Big-endian word/byte order = Baldor/ABB default (`bigEndianWords == true`)
// ============================================================================

enum ubyte MODBUS_FC_READ_HOLDING  = 0x03;
enum ubyte MODBUS_FC_WRITE_SINGLE  = 0x06;
enum ubyte MODBUS_FC_WRITE_MULTI   = 0x10;

private void putReg16Be(ubyte[] buf, size_t off, ushort v) nothrow @nogc pure {
    buf[off]     = cast(ubyte)((v >> 8) & 0xFFU);
    buf[off + 1] = cast(ubyte)(v & 0xFFU);
}

private ushort getReg16Be(const(ubyte)[] buf, size_t off) nothrow @nogc pure {
    return cast(ushort)((cast(ushort)buf[off] << 8) | buf[off + 1]);
}

private void putInt32Modbus(ubyte[] buf, size_t off, int v, bool bigEndianWords) nothrow @nogc pure {
    const uint u = cast(uint)v;
    const ushort hi = cast(ushort)((u >> 16) & 0xFFFFU);
    const ushort lo = cast(ushort)(u & 0xFFFFU);
    if (bigEndianWords) {
        putReg16Be(buf, off,     hi);
        putReg16Be(buf, off + 2, lo);
    } else {
        putReg16Be(buf, off,     lo);
        putReg16Be(buf, off + 2, hi);
    }
}

private int getInt32Modbus(const(ubyte)[] buf, size_t off, bool bigEndianWords) nothrow @nogc pure {
    const ushort w0 = getReg16Be(buf, off);
    const ushort w1 = getReg16Be(buf, off + 2);
    const uint u = bigEndianWords
        ? ((cast(uint)w0 << 16) | w1)
        : ((cast(uint)w1 << 16) | w0);
    return cast(int)u;
}

/// Build `FC 0x06` Write Single Register request (`8 B`).
size_t modbusBuildWriteSingleNogc(ubyte[] outBuf, ubyte slaveId, ushort regAddr, ushort regVal) nothrow @nogc pure {
    if (outBuf.length < 8) return 0;
    outBuf[0] = slaveId;
    outBuf[1] = MODBUS_FC_WRITE_SINGLE;
    putReg16Be(outBuf, 2, regAddr);
    putReg16Be(outBuf, 4, regVal);
    const ushort crc = modbusCrc16Nogc(outBuf[0 .. 6]);
    outBuf[6] = cast(ubyte)(crc & 0xFFU);
    outBuf[7] = cast(ubyte)((crc >> 8) & 0xFFU);
    return 8;
}

/// Build `FC 0x10` Write Multiple Registers (`6` holding regs `@0x0100`: CW, Mode, Pos32, Vel32).
size_t modbusBuildDriveWriteMultiNogc(
    ubyte[] outBuf,
    ubyte slaveId,
    const ref Cia402WireOut cmd,
    bool bigEndianWords
) nothrow @nogc pure {
    // 1(id) + 1(fc) + 2(addr) + 2(qty=6) + 1(bytes=12) + 12(payload) + 2(crc) = 21 bytes
    if (outBuf.length < 21) return 0;
    outBuf[0] = slaveId;
    outBuf[1] = MODBUS_FC_WRITE_MULTI;
    putReg16Be(outBuf, 2, 0x0100);
    putReg16Be(outBuf, 4, 6);
    outBuf[6] = 12;
    putReg16Be(outBuf, 7, cmd.controlword);
    putReg16Be(outBuf, 9, cast(ushort)(cast(ubyte)cmd.modeOfOp));
    putInt32Modbus(outBuf, 11, cmd.targetPos, bigEndianWords);
    const int effVel = cmd.modeOfOp == 3 /* PV */ ? cmd.targetVel : cast(int)cmd.profileVel;
    putInt32Modbus(outBuf, 15, effVel, bigEndianWords);
    const ushort crc = modbusCrc16Nogc(outBuf[0 .. 19]);
    outBuf[19] = cast(ubyte)(crc & 0xFFU);
    outBuf[20] = cast(ubyte)((crc >> 8) & 0xFFU);
    return 21;
}

/// Validate `FC 0x10` Write Multiple Registers 8-byte response (`@nogc nothrow pure`).
bool modbusParseWriteMultiAckNogc(const(ubyte)[] frame, ubyte expectedSlaveId) nothrow @nogc pure {
    if (frame.length != 8) return false;
    if (frame[0] != expectedSlaveId || frame[1] != MODBUS_FC_WRITE_MULTI) return false;
    const ushort crc = modbusCrc16Nogc(frame[0 .. 6]);
    const ushort rxCrc = cast(ushort)(frame[6] | (cast(ushort)frame[7] << 8));
    if (crc != rxCrc) return false;
    return getReg16Be(frame, 2) == 0x0100 && getReg16Be(frame, 4) == 6;
}

/// Build `FC 0x03` Read Holding Registers (`8` regs `@0x0200`: SW, Err, Pos32, Vel32, Trq16, Din16).
size_t modbusBuildDriveReadReqNogc(ubyte[] outBuf, ubyte slaveId) nothrow @nogc pure {
    if (outBuf.length < 8) return 0;
    outBuf[0] = slaveId;
    outBuf[1] = MODBUS_FC_READ_HOLDING;
    putReg16Be(outBuf, 2, 0x0200);
    putReg16Be(outBuf, 4, 8);
    const ushort crc = modbusCrc16Nogc(outBuf[0 .. 6]);
    outBuf[6] = cast(ubyte)(crc & 0xFFU);
    outBuf[7] = cast(ubyte)((crc >> 8) & 0xFFU);
    return 8;
}

/// Strictly validate & parse `FC 0x03` 21-byte response (`1+1+1+16+2` bytes, CRC-16 + endianness).
bool modbusParseDriveReadRespNogc(
    const(ubyte)[] frame,
    ubyte expectedSlaveId,
    bool bigEndianWords,
    out Cia402WireIn outFb
) nothrow @nogc pure {
    outFb = Cia402WireIn.init;
    if (frame.length != 21) return false;
    if (frame[0] != expectedSlaveId || frame[1] != MODBUS_FC_READ_HOLDING) return false;
    if (frame[2] != 16) return false;
    const ushort crc = modbusCrc16Nogc(frame[0 .. 19]);
    const ushort rxCrc = cast(ushort)(frame[19] | (cast(ushort)frame[20] << 8));
    if (crc != rxCrc) return false;

    outFb.statusword    = getReg16Be(frame, 3);
    outFb.errorCode     = getReg16Be(frame, 5);
    outFb.actualPos     = getInt32Modbus(frame, 7, bigEndianWords);
    outFb.actualVel     = getInt32Modbus(frame, 11, bigEndianWords);
    outFb.actualTorque  = cast(short)getReg16Be(frame, 15);
    outFb.digitalInputs = getReg16Be(frame, 17);
    outFb.modeDisp      = 1;
    return true;
}

// ============================================================================
// Profile 3: Generic RS-232 `ascii_line` (`CMD <id> <cw> <pos> <vel>\r\n`)
// ============================================================================

size_t asciiLineBuildCmdNogc(ubyte[] outBuf, ubyte nodeId, const ref Cia402WireOut cmd) nothrow @nogc pure {
    if (outBuf.length < 64) return 0;
    size_t p = 0;
    foreach (c; "CMD ") outBuf[p++] = cast(ubyte)c;
    appendSignedDec(outBuf, p, nodeId);
    outBuf[p++] = ' ';
    appendHexU16(outBuf, p, cmd.controlword);
    outBuf[p++] = ' ';
    appendSignedDec(outBuf, p, cmd.targetPos);
    outBuf[p++] = ' ';
    const int effVel = cmd.modeOfOp == 3 ? cmd.targetVel : cast(int)cmd.profileVel;
    appendSignedDec(outBuf, p, effVel);
    outBuf[p++] = '\r';
    outBuf[p++] = '\n';
    return p;
}

bool asciiLineParseStatusNogc(const(ubyte)[] rawLine, ubyte expectedNode, out Cia402WireIn outFb) nothrow @nogc pure {
    outFb = Cia402WireIn.init;
    size_t len = rawLine.length;
    while (len > 0 && (rawLine[len - 1] == '\r' || rawLine[len - 1] == '\n')) len--;
    if (len < 12 || len > 96) return false;
    const auto s = rawLine[0 .. len];
    if (s[0 .. 4] != cast(const(ubyte)[])"STA ") return false;

    const auto body = s[4 .. $];
    size_t[5] st, en;
    size_t tc = 0, cs = 0;
    for (size_t i = 0; i <= body.length; ++i) {
        if (i == body.length || body[i] == ' ') {
            if (tc >= 5) return false;
            st[tc] = cs;
            en[tc] = i;
            tc++;
            cs = i + 1;
        }
    }
    if (tc != 5) return false;

    int nid = 0, pos = 0, vel = 0;
    uint sw = 0, err = 0;
    if (!parseSignedDecFieldNogc(body[st[0] .. en[0]], nid) || nid != expectedNode) return false;
    if (!parseHexFieldNogc(body[st[1] .. en[1]], sw))                               return false;
    if (!parseSignedDecFieldNogc(body[st[2] .. en[2]], pos))                        return false;
    if (!parseSignedDecFieldNogc(body[st[3] .. en[3]], vel))                        return false;
    if (!parseHexFieldNogc(body[st[4] .. en[4]], err))                              return false;

    outFb.statusword    = cast(ushort)(sw & 0xFFFFU);
    outFb.actualPos     = pos;
    outFb.actualVel     = vel;
    outFb.errorCode     = cast(ushort)(err & 0xFFFFU);
    outFb.modeDisp      = 1;
    outFb.digitalInputs = (1U << 2);
    return true;
}

// ============================================================================
// Decoupled `@nogc nothrow` Serial Bus Engine & Dedicated Worker Thread
// ============================================================================

struct SerialDriveNode {
    ubyte           nodeAddr       = 1;
    bool            online         = false;
    uint            missedReplies  = 0;
    ubyte           watchdogSeq    = 1;
    ushort          latchedFault   = 0;
    Cia402Sequencer seq;
    Cia402WireIn    lastFb;
    uint            lastDout       = 0;
}

struct SerialDriveBus {
    int               fd               = -1;
    bool              ownsFd           = false;
    SerialWireProfile profile          = SerialWireProfile.BaldorHcp;
    bool              modbusBigEndian  = true; // Baldor/ABB default
    uint              baudRate         = BALDOR_PRESET_FMH2A_BAUD;
    bool              hwFlowCrtscts    = false;
    uint              pollHz           = 100;  // 50..250 Hz decoupled worker cadence
    uint              replyTimeoutUs   = 3_500;
    uint              maxMissedReplies = 3;
    uint              nodeCount        = 1;
    ulong             cycleSeq         = 0;
    double            dtSec            = 0.010;
    ShmBusBridge      bridge;

    SerialDriveNode[MOTION_MAX_AXES] nodes;
    ubyte[128] txBuf = 0;
    ubyte[128] rxBuf = 0;

    // Dedicated POSIX worker thread fields
    shared(MechShmLayout*) workerShm     = null;
    shared uint            stopRequested = 0U;
    shared uint            workerRunning = 0U;
    pthread_t              workerThread;

    void setWorkerShmNogc(MechShmLayout* shm) nothrow @nogc {
        atomicStore!(MemoryOrder.rel)(workerShm, cast(shared(MechShmLayout*))shm);
    }

    void initialize(
        const(char)[] busId,
        SerialWireProfile prof,
        const(ubyte)[] nodeAddrs,
        uint pollHzIn = 100,
        uint baudIn = BALDOR_PRESET_FMH2A_BAUD,
        bool bigEndian = true,
        uint maxMissed = 3,
        uint leaseMs = 250
    ) nothrow @nogc {
        profile          = prof;
        modbusBigEndian  = bigEndian;
        baudRate         = baudIn;
        pollHz           = pollHzIn < 50 ? 50U : (pollHzIn > 250 ? 250U : pollHzIn);
        dtSec            = 1.0 / cast(double)pollHz;
        maxMissedReplies = maxMissed >= 1 ? maxMissed : 3U;
        nodeCount        = nodeAddrs.length <= MOTION_MAX_AXES ? cast(uint)nodeAddrs.length : cast(uint)MOTION_MAX_AXES;
        if (nodeCount == 0) nodeCount = 1;
        cycleSeq         = 0;

        bridge.configure(busId.length > 0 ? busId : MOTION_BUS_RS485, nodeCount, leaseMs);
        for (uint i = 0; i < nodeCount; ++i) {
            nodes[i]          = SerialDriveNode.init;
            nodes[i].nodeAddr = nodeAddrs.length > i ? nodeAddrs[i] : cast(ubyte)(i + 1);
        }
    }

    void closePortNogc() nothrow @nogc {
        if (ownsFd && fd >= 0) {
            close(fd);
        }
        fd     = -1;
        ownsFd = false;
    }

    private bool readExactBytesTimeoutNogc(ubyte[] dst, uint timeoutUs) nothrow @nogc {
        if (fd < 0 || dst.length == 0) return false;
        size_t got = 0;
        const ulong deadlineNs = monotonicNs() + cast(ulong)timeoutUs * 1_000UL;
        while (got < dst.length) {
            const auto n = read(fd, dst.ptr + got, dst.length - got);
            if (n > 0) {
                got += cast(size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (monotonicNs() >= deadlineNs) return false;
            pause();
        }
        return true;
    }

    private ptrdiff_t readLineTimeoutNogc(ubyte[] dst, uint timeoutUs) nothrow @nogc {
        if (fd < 0 || dst.length < 4) return -1;
        size_t got = 0;
        const ulong deadlineNs = monotonicNs() + cast(ulong)timeoutUs * 1_000UL;
        while (got < dst.length) {
            ubyte ch = 0;
            const auto n = read(fd, &ch, 1);
            if (n == 1) {
                dst[got++] = ch;
                if (ch == '\r' || ch == '\n') {
                    if (got >= 4) return cast(ptrdiff_t)got;
                }
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (monotonicNs() >= deadlineNs) return 0;
            pause();
        }
        return -1; // Overflow without terminator
    }

    /// Execute one `@nogc nothrow` poll cycle across configured serial drives.
    void stepCycleNogc(MechShmLayout* shm, ulong nowNs, double jitterUs = 0.0) nothrow @nogc {
        cycleSeq++;
        if (shm !is null) {
            ensureBusSlotsBoundNogc(shm, bridge, nowNs);
        }

        const bool hbExpired = isStudioHeartbeatExpiredNogc(shm, bridge, nowNs);
        if (hbExpired && !bridge.leaseTripped) {
            bridge.leaseTripped = true;
            bridge.bumpDisarmGen();
            for (uint i = 0; i < nodeCount; ++i) {
                nodes[i].seq.resetOnBusLoss();
                if (shm !is null) disarmAxisCommandsInShmNogc(shm, bridge.axes[i], nowNs);
            }
            g_motion_diag_ring.enqueueNogc(DIAG_SEV_WARN, FAULT_SERIAL_DRIVE_TIMEOUT,
                bridge.busSlice(), 0, "Studio engine_heartbeat_ns expired; disarmed serial drives");
        } else if (!hbExpired && bridge.leaseTripped) {
            bridge.leaseTripped = false;
        }

        uint onlineCount = 0U;
        uint validReplies = 0U;

        for (uint i = 0; i < nodeCount; ++i) {
            auto nd = &nodes[i];
            Cia402WireOut wOut;
            DriveCommandInput cmd;
            if (shm !is null) cmd = readAxisCommandSnapshotNogc(shm, bridge.axes[i]);
            if (!isAxisActuationPermittedNogc(shm, bridge, cmd.manualLease, nowNs)) {
                wOut.controlword = 0x0000;
                wOut.targetPos   = nd.lastFb.actualPos;
                nd.lastDout      = 0;
            } else {
                if (cmd.faultReset) nd.latchedFault = 0;
                wOut        = nd.seq.step(cmd, nd.lastFb, dtSec);
                nd.lastDout = wOut.digitalOut;
            }

            bool okReply = false;
            Cia402WireIn rxFb = nd.lastFb;

            if (fd >= 0) {
                drainInputBufferNogc(fd);
                nd.watchdogSeq++;

                final switch (profile) {
                    case SerialWireProfile.BaldorHcp: {
                        const size_t txLen = baldorHcpBuildPollFrameNogc(txBuf[], nd.nodeAddr, wOut, nd.watchdogSeq);
                        if (txLen > 0 && writeAllNonBlockingNogc(fd, txBuf[0 .. txLen])) {
                            const ptrdiff_t rl = readLineTimeoutNogc(rxBuf[], replyTimeoutUs);
                            if (rl > 0) {
                                okReply = baldorHcpParseReplyNogc(rxBuf[0 .. cast(size_t)rl], nd.nodeAddr, nd.watchdogSeq, rxFb);
                            }
                        }
                        break;
                    }
                    case SerialWireProfile.ModbusRtu: {
                        const size_t wLen = modbusBuildDriveWriteMultiNogc(txBuf[], nd.nodeAddr, wOut, modbusBigEndian);
                        if (wLen > 0 && writeAllNonBlockingNogc(fd, txBuf[0 .. wLen])) {
                            if (readExactBytesTimeoutNogc(rxBuf[0 .. 8], replyTimeoutUs) &&
                                modbusParseWriteMultiAckNogc(rxBuf[0 .. 8], nd.nodeAddr)) {
                                const size_t rLen = modbusBuildDriveReadReqNogc(txBuf[], nd.nodeAddr);
                                if (rLen > 0 && writeAllNonBlockingNogc(fd, txBuf[0 .. rLen])) {
                                    if (readExactBytesTimeoutNogc(rxBuf[0 .. 21], replyTimeoutUs)) {
                                        okReply = modbusParseDriveReadRespNogc(rxBuf[0 .. 21], nd.nodeAddr, modbusBigEndian, rxFb);
                                    }
                                }
                            }
                        }
                        break;
                    }
                    case SerialWireProfile.AsciiLine: {
                        const size_t txLen = asciiLineBuildCmdNogc(txBuf[], nd.nodeAddr, wOut);
                        if (txLen > 0 && writeAllNonBlockingNogc(fd, txBuf[0 .. txLen])) {
                            const ptrdiff_t rl = readLineTimeoutNogc(rxBuf[], replyTimeoutUs);
                            if (rl > 0) {
                                okReply = asciiLineParseStatusNogc(rxBuf[0 .. cast(size_t)rl], nd.nodeAddr, rxFb);
                            }
                        }
                        break;
                    }
                }
            }

            if (okReply) {
                if (!nd.online) {
                    nd.online       = true;
                    nd.latchedFault = 0;
                    bridge.bumpAxisBootGen(i);
                }
                nd.missedReplies = 0;
                nd.lastFb        = rxFb;
                validReplies++;
                onlineCount++;
                const ushort errOvr = nd.seq.handshakeFaultCode != 0 ? nd.seq.handshakeFaultCode : nd.latchedFault;
                writeAxisFeedbackNogc(shm, bridge, i, true, nd.lastFb, nd.lastDout, errOvr, nowNs);
            } else {
                nd.missedReplies++;
                if (nd.missedReplies < maxMissedReplies && nd.online) {
                    onlineCount++;
                    writeAxisFeedbackNogc(shm, bridge, i, true, nd.lastFb, nd.lastDout, nd.latchedFault, nowNs);
                } else {
                    if (nd.online) {
                        nd.online = false;
                        bridge.bumpAxisBootGen(i);
                        bridge.bumpDisarmGen();
                        g_motion_diag_ring.enqueueNogc(DIAG_SEV_ERROR, FAULT_SERIAL_DRIVE_TIMEOUT,
                            bridge.busSlice(), nd.nodeAddr, "Serial drive missed >= max_missed_replies; latched 0xFF39");
                    }
                    nd.seq.resetOnBusLoss();
                    nd.latchedFault = FAULT_SERIAL_DRIVE_TIMEOUT; // 0xFF39
                    writeAxisFeedbackNogc(shm, bridge, i, false, nd.lastFb, 0U, FAULT_SERIAL_DRIVE_TIMEOUT, nowNs);
                }
            }
        }

        const bool busHealthy = (nodeCount > 0 && onlineCount == nodeCount);
        writeBusHealthNogc(shm, bridge, cast(long)cycleSeq, busHealthy, onlineCount, nodeCount, validReplies, jitterUs, nowNs);
    }

    bool startWorkerThreadNogc(MechShmLayout* shm) nothrow @nogc {
        if (atomicLoad!(MemoryOrder.acq)(workerRunning) != 0U) return true;
        setWorkerShmNogc(shm);
        atomicStore!(MemoryOrder.rel)(stopRequested, 0U);
        if (pthread_create(&workerThread, null, &serialWorkerThreadEntry, cast(void*)&this) != 0) {
            return false;
        }
        atomicStore!(MemoryOrder.rel)(workerRunning, 1U);
        return true;
    }

    void stopWorkerThreadNogc() nothrow @nogc {
        if (atomicLoad!(MemoryOrder.acq)(workerRunning) == 0U) return;
        atomicStore!(MemoryOrder.rel)(stopRequested, 1U);
        pthread_join(workerThread, null);
        atomicStore!(MemoryOrder.rel)(workerRunning, 0U);
    }
}

private extern(C) void* serialWorkerThreadEntry(void* arg) nothrow @nogc {
    auto bus = cast(SerialDriveBus*)arg;
    if (bus is null) return null;

    // Pre-touch 16 KiB thread stack before entering cyclic polling
    ubyte[16_384] stackWarm = 0;
    stackWarm[0] = stackWarm[$ - 1];

    const ulong periodNs = 1_000_000_000UL / cast(ulong)(bus.pollHz > 0 ? bus.pollHz : 100U);
    timespec nextWake;
    clock_gettime(CLOCK_MONOTONIC, &nextWake);
    ulong expectedNs = cast(ulong)nextWake.tv_sec * 1_000_000_000UL + cast(ulong)nextWake.tv_nsec;

    while (atomicLoad!(MemoryOrder.acq)(bus.stopRequested) == 0U) {
        expectedNs += periodNs;
        nextWake.tv_sec  = cast(typeof(nextWake.tv_sec))(expectedNs / 1_000_000_000UL);
        nextWake.tv_nsec = cast(typeof(nextWake.tv_nsec))(expectedNs % 1_000_000_000UL);
        clock_nanosleep(CLOCK_MONOTONIC, LINUX_TIMER_ABSTIME, &nextWake, null);

        const ulong nowNs = monotonicNs();
        const double jitterUs = nowNs > expectedNs
            ? cast(double)(nowNs - expectedNs) / 1_000.0
            : 0.0;
        auto curShm = cast(MechShmLayout*)atomicLoad!(MemoryOrder.acq)(bus.workerShm);
        bus.stepCycleNogc(curShm, nowNs, jitterUs);
    }
    return null;
}

// ============================================================================
// Simulated Serial Drive Responder (`openpty` / `/dev/ptmx` Slave Side)
// ============================================================================

struct SimSerialDriveResponder {
    int               slaveFd         = -1;
    SerialWireProfile profile         = SerialWireProfile.BaldorHcp;
    ubyte             nodeAddr        = 1;
    bool              bigEndianWords  = true;
    bool              cableConnected  = true;
    SimCia402DrivePlant plant;
    ubyte[256]        accumBuf = 0;
    size_t            accumLen = 0;
    ubyte[128]        txBuf    = 0;

    void initialize(int fd, SerialWireProfile prof, ubyte addr, bool bigEndian = true) nothrow @nogc {
        slaveFd        = fd;
        profile        = prof;
        nodeAddr       = addr;
        bigEndianWords = bigEndian;
        cableConnected = true;
        accumLen       = 0;
        plant          = SimCia402DrivePlant.init;
        plant.digitalInputs = (1U << 2);
    }

    void pollAndRespondNogc(double dtSec = 0.010) nothrow @nogc {
        if (slaveFd < 0) return;
        ubyte[128] chunk = void;
        for (;;) {
            const auto n = read(slaveFd, chunk.ptr, chunk.length);
            if (n <= 0) break;
            if (!cableConnected) {
                accumLen = 0;
                continue;
            }
            for (size_t i = 0; i < cast(size_t)n; ++i) {
                if (accumLen < accumBuf.length) {
                    accumBuf[accumLen++] = chunk[i];
                } else {
                    accumLen = 0;
                }
            }
        }
        if (!cableConnected || accumLen == 0) return;

        final switch (profile) {
            case SerialWireProfile.BaldorHcp: {
                // Process complete '\r'-terminated HCP command `:W<node2>,<cw4>,<pos>,<vel>,<dout2>,<wd2>*<xor2>\r`
                for (size_t i = 0; i < accumLen; ++i) {
                    if (accumBuf[i] != '\r') continue;
                    const auto line = accumBuf[0 .. i];
                    if (line.length >= 14 && line[0] == ':' && line[1] == 'W' && line[$ - 3] == '*') {
                        uint rxCsum = 0;
                        if (parseHexFieldNogc(line[$ - 2 .. $], rxCsum) &&
                            cast(ubyte)rxCsum == hcpComputeXorNogc(line[1 .. $ - 3])) {
                            const auto body = line[2 .. $ - 3];
                            size_t[6] st, en;
                            size_t tc = 0, cs = 0;
                            for (size_t k = 0; k <= body.length && tc < 6; ++k) {
                                if (k == body.length || body[k] == ',') {
                                    st[tc] = cs; en[tc] = k; tc++; cs = k + 1;
                                }
                            }
                            uint nid = 0, cw = 0, dout = 0, wd = 0;
                            int pos = 0, vel = 0;
                            if (tc == 6 &&
                                parseHexFieldNogc(body[st[0] .. en[0]], nid) && nid == nodeAddr &&
                                parseHexFieldNogc(body[st[1] .. en[1]], cw) &&
                                parseSignedDecFieldNogc(body[st[2] .. en[2]], pos) &&
                                parseSignedDecFieldNogc(body[st[3] .. en[3]], vel) &&
                                parseHexFieldNogc(body[st[4] .. en[4]], dout) &&
                                parseHexFieldNogc(body[st[5] .. en[5]], wd)) {
                                Cia402WireOut rx;
                                rx.controlword = cast(ushort)cw;
                                rx.modeOfOp    = 1;
                                rx.targetPos   = pos;
                                rx.profileVel  = vel > 0 ? cast(uint)vel : 20_000U;
                                rx.digitalOut  = dout;
                                auto fb = plant.step(rx, dtSec);
                                const size_t rLen = baldorHcpBuildReplyFrameNogc(txBuf[], nodeAddr, fb, cast(ubyte)wd);
                                if (rLen > 0) writeAllNonBlockingNogc(slaveFd, txBuf[0 .. rLen]);
                            }
                        }
                    }
                    const size_t rem = accumLen - (i + 1);
                    for (size_t m = 0; m < rem; ++m) accumBuf[m] = accumBuf[i + 1 + m];
                    accumLen = rem;
                    break;
                }
                break;
            }
            case SerialWireProfile.ModbusRtu: {
                while (accumLen > 0) {
                    if (accumBuf[0] != nodeAddr) {
                        for (size_t m = 0; m + 1 < accumLen; ++m) accumBuf[m] = accumBuf[m + 1];
                        accumLen--;
                        continue;
                    }
                    if (accumLen < 2) break;
                    const ubyte fc = accumBuf[1];
                    if (fc == MODBUS_FC_WRITE_MULTI) {
                        if (accumLen < 21) break;
                        const ushort crc = modbusCrc16Nogc(accumBuf[0 .. 19]);
                        const ushort rxCrc = cast(ushort)(accumBuf[19] | (cast(ushort)accumBuf[20] << 8));
                        if (crc == rxCrc && accumBuf[6] == 12) {
                            Cia402WireOut rx;
                            rx.controlword = getReg16Be(accumBuf[], 7);
                            rx.modeOfOp    = cast(byte)(getReg16Be(accumBuf[], 9) & 0xFFU);
                            rx.targetPos   = getInt32Modbus(accumBuf[], 11, bigEndianWords);
                            const int v    = getInt32Modbus(accumBuf[], 15, bigEndianWords);
                            rx.targetVel   = v;
                            rx.profileVel  = v > 0 ? cast(uint)v : 20_000U;
                            plant.step(rx, dtSec);

                            // 8-byte FC 0x10 echo response
                            memcpy(txBuf.ptr, accumBuf.ptr, 6);
                            const ushort rcrc = modbusCrc16Nogc(txBuf[0 .. 6]);
                            txBuf[6] = cast(ubyte)(rcrc & 0xFFU);
                            txBuf[7] = cast(ubyte)((rcrc >> 8) & 0xFFU);
                            writeAllNonBlockingNogc(slaveFd, txBuf[0 .. 8]);
                        }
                        const size_t rem = accumLen - 21;
                        for (size_t m = 0; m < rem; ++m) accumBuf[m] = accumBuf[21 + m];
                        accumLen = rem;
                    } else if (fc == MODBUS_FC_READ_HOLDING) {
                        if (accumLen < 8) break;
                        const ushort crc = modbusCrc16Nogc(accumBuf[0 .. 6]);
                        const ushort rxCrc = cast(ushort)(accumBuf[6] | (cast(ushort)accumBuf[7] << 8));
                        if (crc == rxCrc && getReg16Be(accumBuf[], 2) == 0x0200 && getReg16Be(accumBuf[], 4) == 8) {
                            txBuf[0] = nodeAddr;
                            txBuf[1] = MODBUS_FC_READ_HOLDING;
                            txBuf[2] = 16;
                            putReg16Be(txBuf[], 3, plant.statusword);
                            putReg16Be(txBuf[], 5, plant.errorCode);
                            putInt32Modbus(txBuf[], 7, plant.actualPos, bigEndianWords);
                            putInt32Modbus(txBuf[], 11, plant.actualVel, bigEndianWords);
                            putReg16Be(txBuf[], 15, cast(ushort)plant.actualTorque);
                            putReg16Be(txBuf[], 17, cast(ushort)(plant.digitalInputs & 0xFFFFU));
                            const ushort rcrc = modbusCrc16Nogc(txBuf[0 .. 19]);
                            txBuf[19] = cast(ubyte)(rcrc & 0xFFU);
                            txBuf[20] = cast(ubyte)((rcrc >> 8) & 0xFFU);
                            writeAllNonBlockingNogc(slaveFd, txBuf[0 .. 21]);
                        }
                        const size_t rem = accumLen - 8;
                        for (size_t m = 0; m < rem; ++m) accumBuf[m] = accumBuf[8 + m];
                        accumLen = rem;
                    } else {
                        for (size_t m = 0; m + 1 < accumLen; ++m) accumBuf[m] = accumBuf[m + 1];
                        accumLen--;
                    }
                }
                break;
            }
            case SerialWireProfile.AsciiLine: {
                for (size_t i = 0; i < accumLen; ++i) {
                    if (accumBuf[i] != '\n') continue;
                    size_t ln = i;
                    if (ln > 0 && accumBuf[ln - 1] == '\r') ln--;
                    const auto line = accumBuf[0 .. ln];
                    if (line.length >= 10 && line[0 .. 4] == cast(const(ubyte)[])"CMD ") {
                        const auto body = line[4 .. $];
                        size_t[4] st, en;
                        size_t tc = 0, cs = 0;
                        for (size_t k = 0; k <= body.length && tc < 4; ++k) {
                            if (k == body.length || body[k] == ' ') {
                                st[tc] = cs; en[tc] = k; tc++; cs = k + 1;
                            }
                        }
                        int nid = 0, pos = 0, vel = 0;
                        uint cw = 0;
                        if (tc == 4 &&
                            parseSignedDecFieldNogc(body[st[0] .. en[0]], nid) && nid == nodeAddr &&
                            parseHexFieldNogc(body[st[1] .. en[1]], cw) &&
                            parseSignedDecFieldNogc(body[st[2] .. en[2]], pos) &&
                            parseSignedDecFieldNogc(body[st[3] .. en[3]], vel)) {
                            Cia402WireOut rx;
                            rx.controlword = cast(ushort)cw;
                            rx.modeOfOp    = 1;
                            rx.targetPos   = pos;
                            rx.profileVel  = vel > 0 ? cast(uint)vel : 20_000U;
                            auto fb = plant.step(rx, dtSec);

                            size_t p = 0;
                            foreach (c; "STA ") txBuf[p++] = cast(ubyte)c;
                            appendSignedDec(txBuf[], p, nodeAddr);
                            txBuf[p++] = ' ';
                            appendHexU16(txBuf[], p, fb.statusword);
                            txBuf[p++] = ' ';
                            appendSignedDec(txBuf[], p, fb.actualPos);
                            txBuf[p++] = ' ';
                            appendSignedDec(txBuf[], p, fb.actualVel);
                            txBuf[p++] = ' ';
                            appendHexU16(txBuf[], p, fb.errorCode);
                            txBuf[p++] = '\r';
                            txBuf[p++] = '\n';
                            writeAllNonBlockingNogc(slaveFd, txBuf[0 .. p]);
                        }
                    }
                    const size_t rem = accumLen - (i + 1);
                    for (size_t m = 0; m < rem; ++m) accumBuf[m] = accumBuf[i + 1 + m];
                    accumLen = rem;
                    break;
                }
                break;
            }
        }
    }
}

static assert(__traits(compiles, () nothrow @nogc {
    SerialDriveBus sb;
    ubyte[1] addrs = [1];
    sb.initialize("RS485", SerialWireProfile.BaldorHcp, addrs[], 100, BALDOR_PRESET_FMH2A_BAUD, true, 3, 250);
    sb.stepCycleNogc(null, 1_000_000UL, 0.1);
    ubyte[64] raw = 0x42;
    Cia402WireIn fb;
    cast(void)baldorHcpParseReplyNogc(raw[], 1, 1, fb);
    cast(void)modbusParseDriveReadRespNogc(raw[0 .. 21], 1, true, fb);
    cast(void)asciiLineParseStatusNogc(raw[], 1, fb);
}));
