module core.raw_link;

import core.atomic : pause;
import core.stdc.errno : errno, EAGAIN, EWOULDBLOCK, EINTR;
import core.stdc.stdlib : getenv;
import core.stdc.string : memcpy, memset, strlen;
import core.sys.posix.fcntl : fcntl, F_GETFL, F_SETFL, O_NONBLOCK;
import core.sys.posix.netinet.in_ : htons;
import core.sys.posix.sys.ioctl : ioctl;
import core.sys.posix.sys.socket : socket, socketpair, bind, setsockopt, send, recv, recvfrom, sockaddr,
    socklen_t, AF_UNIX, SOCK_RAW, SOCK_DGRAM, SOL_SOCKET, SO_DONTROUTE, SO_SNDBUF, SO_RCVBUF;
import core.sys.posix.time : clock_gettime, CLOCK_MONOTONIC, timespec;
import core.sys.posix.unistd : close, readlink;

enum int LINUX_MSG_DONTWAIT       = 0x40;

enum int LINUX_AF_PACKET          = 17;
enum int LINUX_SOL_PACKET         = 263;
enum int LINUX_PACKET_ADD_MEMBERSHIP = 1;
enum ushort LINUX_PACKET_MR_MULTICAST = 0;
enum ushort LINUX_PACKET_MR_PROMISC   = 1;
enum ubyte  LINUX_PACKET_OUTGOING     = 4;
enum int LINUX_SOCK_CLOEXEC       = 0x80000;
enum int LINUX_MSG_NOSIGNAL       = 0x4000;
enum ulong LINUX_SIOCGIFINDEX     = 0x8933UL;
enum ulong LINUX_SIOCGIFHWADDR    = 0x8927UL;
enum ulong LINUX_SIOCGIFFLAGS     = 0x8913UL;
enum ulong LINUX_SIOCSIFFLAGS     = 0x8914UL;
enum short LINUX_IFF_UP           = 0x1;
enum short LINUX_IFF_BROADCAST    = 0x2;
enum short LINUX_IFF_PROMISC      = 0x100;

extern(C) private struct SockAddrLl {
    ushort   sll_family;
    ushort   sll_protocol;
    int      sll_ifindex;
    ushort   sll_hatype;
    ubyte    sll_pkttype;
    ubyte    sll_halen;
    ubyte[8] sll_addr;
}

extern(C) private struct PacketMreq {
    int      mr_ifindex;
    ushort   mr_type;
    ushort   mr_alen;
    ubyte[8] mr_address;
}

extern(C) private struct IfReq {
    char[16] ifr_name = 0;
    union {
        int       ifr_ifindex;
        short     ifr_flags;
        ubyte[24] ifr_raw;
    }
}

/// Monotonic nanosecond clock (`CLOCK_MONOTONIC`), strictly `@nogc nothrow`.
ulong monotonicNs() nothrow @nogc {
    timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0UL;
    return cast(ulong)ts.tv_sec * 1_000_000_000UL + cast(ulong)ts.tv_nsec;
}

/// Elapsed monotonic nanoseconds safe against unsigned wrap.
ulong elapsedNsWrapSafe(ulong nowNs, ulong prevNs) nothrow @nogc pure {
    return nowNs >= prevNs ? (nowNs - prevNs) : 0UL;
}

private bool sliceContainsNogc(const(char)[] hay, const(char)[] needle) nothrow @nogc pure {
    if (needle.length == 0 || hay.length < needle.length) return false;
    const size_t lim = hay.length - needle.length;
    for (size_t i = 0; i <= lim; ++i) {
        if (hay[i .. i + needle.length] == needle) return true;
    }
    return false;
}

/// Reject USB NICs (`enx*` or sysfs `/usb` path) unless `MECH_ALLOW_USB_NIC=1`.
bool isInterfaceUsbRejectedNogc(const(char)[] ifName) nothrow @nogc {
    const(char)* allowEnv = getenv("MECH_ALLOW_USB_NIC");
    if (allowEnv !is null && allowEnv[0] == '1') return false;
    if (ifName.length >= 3 && ifName[0 .. 3] == "enx") return true;

    char[128] sysPath = 0;
    enum string pfx = "/sys/class/net/";
    enum string sfx = "/device";
    if (pfx.length + ifName.length + sfx.length >= sysPath.length) return false;
    size_t p = 0;
    foreach (c; pfx)    sysPath[p++] = c;
    foreach (c; ifName) sysPath[p++] = c;
    foreach (c; sfx)    sysPath[p++] = c;
    sysPath[p] = 0;

    char[256] linkTarget = 0;
    const auto n = readlink(sysPath.ptr, linkTarget.ptr, linkTarget.length - 1);
    if (n > 0) {
        return sliceContainsNogc(linkTarget[0 .. cast(size_t)n], "/usb");
    }
    return false;
}

/// Non-blocking raw Layer-2 (`AF_PACKET`) OR unprivileged `socketpair(AF_UNIX, SOCK_DGRAM)` frame link.
struct RawPacketLink {
    int      fd          = -1;
    int      peerFd      = -1; // >= 0 only when created via `openLoopbackPair`
    int      ifindex     = 0;
    int      lastErrno   = 0;
    bool     usbRejected = false;
    ushort   etherType   = 0;
    ubyte[6] localMac    = [0x02, 0x4D, 0x45, 0x43, 0x48, 0x01];
    bool     isLoopback  = false;
    void*    loopbackSimCtx = null;
    void function(void*) nothrow @nogc loopbackSimStepFn = null;

    bool isOpen() const nothrow @nogc pure {
        return fd >= 0;
    }

    void closeLink() nothrow @nogc {
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
        if (peerFd >= 0) {
            close(peerFd);
            peerFd = -1;
        }
        ifindex     = 0;
        isLoopback  = false;
    }

    /// Open a rootless `AF_UNIX` `SOCK_DGRAM` frame-preserving pair for deterministic `--selftest` co-sims.
    bool openLoopbackPair(ushort ethType, out int outSlaveEndFd) nothrow @nogc {
        closeLink();
        lastErrno     = 0;
        usbRejected   = false;
        outSlaveEndFd = -1;
        int[2] sv = [-1, -1];
        if (socketpair(AF_UNIX, SOCK_DGRAM | LINUX_SOCK_CLOEXEC, 0, sv) != 0) {
            lastErrno = errno;
            return false;
        }
        for (size_t i = 0; i < 2; ++i) {
            int fl = fcntl(sv[i], F_GETFL, 0);
            if (fl >= 0) fcntl(sv[i], F_SETFL, fl | O_NONBLOCK);
            int bufBytes = 262_144;
            setsockopt(sv[i], SOL_SOCKET, SO_SNDBUF, &bufBytes, cast(uint)bufBytes.sizeof);
            setsockopt(sv[i], SOL_SOCKET, SO_RCVBUF, &bufBytes, cast(uint)bufBytes.sizeof);
        }
        fd            = sv[0];
        peerFd        = sv[1];
        outSlaveEndFd = sv[1];
        etherType     = ethType;
        isLoopback    = true;
        return true;
    }

    /// Attach an existing pre-created non-blocking socket descriptor (e.g. external hub test harness).
    void attachSocketFd(int existingFd, ushort ethType) nothrow @nogc {
        closeLink();
        lastErrno   = 0;
        usbRejected = false;
        fd          = existingFd;
        peerFd      = -1;
        etherType   = ethType;
        isLoopback  = true;
    }

    /// Open a live `AF_PACKET` (`SOCK_RAW`) socket on `ifName` for `ethType` (`0x88A4` or `0x88AB`).
    bool openRawInterface(const(char)[] ifName, ushort ethType, bool enablePromisc = true) nothrow @nogc {
        closeLink();
        lastErrno   = 0;
        usbRejected = false;
        if (ifName.length == 0 || ifName.length >= 16) {
            lastErrno = 22; // EINVAL
            return false;
        }
        if (isInterfaceUsbRejectedNogc(ifName)) {
            usbRejected = true;
            lastErrno   = 1; // EPERM
            return false;
        }

        const ushort protoBe = htons(ethType);
        int s = socket(LINUX_AF_PACKET, SOCK_RAW | LINUX_SOCK_CLOEXEC, protoBe);
        if (s < 0) {
            lastErrno = errno;
            return false;
        }

        IfReq ifr;
        for (size_t i = 0; i < ifName.length; ++i) ifr.ifr_name[i] = ifName[i];

        if (ioctl(s, LINUX_SIOCGIFINDEX, &ifr) != 0) {
            lastErrno = errno;
            close(s);
            return false;
        }
        const int idx = ifr.ifr_ifindex;

        memset(&ifr.ifr_raw, 0, ifr.ifr_raw.sizeof);
        if (ioctl(s, LINUX_SIOCGIFHWADDR, &ifr) == 0) {
            memcpy(localMac.ptr, ifr.ifr_raw.ptr + 2, 6);
        }

        // Bring interface UP if needed without clobbering existing flags
        memset(&ifr.ifr_raw, 0, ifr.ifr_raw.sizeof);
        if (ioctl(s, LINUX_SIOCGIFFLAGS, &ifr) == 0) {
            const short desired = cast(short)(ifr.ifr_flags | LINUX_IFF_UP | LINUX_IFF_BROADCAST);
            if (desired != ifr.ifr_flags) {
                ifr.ifr_flags = desired;
                ioctl(s, LINUX_SIOCSIFFLAGS, &ifr);
            }
        }

        SockAddrLl sll;
        memset(&sll, 0, sll.sizeof);
        sll.sll_family   = LINUX_AF_PACKET;
        sll.sll_protocol = protoBe;
        sll.sll_ifindex  = idx;
        if (bind(s, cast(const(sockaddr)*)&sll, cast(uint)sll.sizeof) != 0) {
            lastErrno = errno;
            close(s);
            return false;
        }

        int dontRoute = 1;
        setsockopt(s, SOL_SOCKET, SO_DONTROUTE, &dontRoute, cast(uint)dontRoute.sizeof);
        int bufBytes = 262_144;
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, &bufBytes, cast(uint)bufBytes.sizeof);
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, &bufBytes, cast(uint)bufBytes.sizeof);

        int fl = fcntl(s, F_GETFL, 0);
        if (fl >= 0) fcntl(s, F_SETFL, fl | O_NONBLOCK);

        if (enablePromisc) {
            PacketMreq pm;
            memset(&pm, 0, pm.sizeof);
            pm.mr_ifindex = idx;
            pm.mr_type    = LINUX_PACKET_MR_PROMISC;
            setsockopt(s, LINUX_SOL_PACKET, LINUX_PACKET_ADD_MEMBERSHIP, &pm, cast(uint)pm.sizeof);
        }

        fd         = s;
        ifindex    = idx;
        etherType  = ethType;
        isLoopback = false;
        return true;
    }

    /// Join a Layer-2 multicast MAC group (`PACKET_ADD_MEMBERSHIP` `PACKET_MR_MULTICAST`).
    bool addMulticastGroupNogc(const ref ubyte[6] mcastMac) nothrow @nogc {
        if (fd < 0) return false;
        if (isLoopback) return true;
        PacketMreq mr;
        memset(&mr, 0, mr.sizeof);
        mr.mr_ifindex = ifindex;
        mr.mr_type    = LINUX_PACKET_MR_MULTICAST;
        mr.mr_alen    = 6;
        memcpy(mr.mr_address.ptr, mcastMac.ptr, 6);
        return setsockopt(fd, LINUX_SOL_PACKET, LINUX_PACKET_ADD_MEMBERSHIP, &mr, cast(uint)mr.sizeof) == 0;
    }

    /// Non-blocking `@nogc nothrow` frame transmit.
    bool sendFrameNogc(const(ubyte)[] frame) nothrow @nogc {
        if (fd < 0 || frame.length < 14) return false;
        for (uint retry = 0; retry < 3U; ++retry) {
            const auto n = send(fd, frame.ptr, frame.length, LINUX_MSG_DONTWAIT | LINUX_MSG_NOSIGNAL);
            if (n == cast(ptrdiff_t)frame.length) {
                if (isLoopback && loopbackSimStepFn !is null) {
                    loopbackSimStepFn(loopbackSimCtx);
                }
                return true;
            }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        return false;
    }

    /// Immediate non-blocking `@nogc nothrow` frame receive (`<= 0` when empty).
    /// Drops kernel `PACKET_OUTGOING` self-echoes on `AF_PACKET` sockets in `O(1)`.
    ptrdiff_t recvFrameNonBlockingNogc(ubyte[] rxBuf) nothrow @nogc {
        if (fd < 0 || rxBuf.length == 0) return -1;
        for (;;) {
            if (isLoopback) {
                const auto n = recv(fd, rxBuf.ptr, rxBuf.length, LINUX_MSG_DONTWAIT);
                if (n >= 0) return n;
            } else {
                SockAddrLl sll = void;
                socklen_t sllLen = cast(socklen_t)sll.sizeof;
                const auto n = recvfrom(fd, rxBuf.ptr, rxBuf.length, LINUX_MSG_DONTWAIT, cast(sockaddr*)&sll, &sllLen);
                if (n >= 0) {
                    if (sllLen >= SockAddrLl.sll_pkttype.offsetof + 1 && sll.sll_pkttype == LINUX_PACKET_OUTGOING) {
                        continue;
                    }
                    return n;
                }
            }
            const int e = errno;
            if (e == EINTR) continue;
            if (e == EAGAIN || e == EWOULDBLOCK) return 0;
            return -1;
        }
    }

    /// Bounded microsecond spin-poll receive (`pres_timeout_us` e.g. `35 us`), strictly `@nogc nothrow`.
    ptrdiff_t recvFrameTimeoutNogc(ubyte[] rxBuf, uint timeoutUs) nothrow @nogc {
        ptrdiff_t n = recvFrameNonBlockingNogc(rxBuf);
        if (n > 0 || timeoutUs == 0U) return n;

        const ulong deadlineNs = monotonicNs() + cast(ulong)timeoutUs * 1_000UL;
        for (;;) {
            pause();
            n = recvFrameNonBlockingNogc(rxBuf);
            if (n > 0) return n;
            if (monotonicNs() >= deadlineNs) return 0;
        }
    }
}

static assert(__traits(compiles, () nothrow @nogc {
    RawPacketLink lnk;
    ubyte[64] buf = 0;
    cast(void)lnk.sendFrameNogc(buf[]);
    cast(void)lnk.recvFrameTimeoutNogc(buf[], 35U);
}));
