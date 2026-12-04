module core.shm_bridge;

import core.atomic : atomicLoad, atomicStore, atomicOp, cas, MemoryOrder;
import core.stdc.errno : errno;
import core.stdc.math : isNaN = isnan, isfinite;
import core.stdc.stdio : fprintf, fflush, snprintf, stderr;
import core.stdc.string : memset;
import core.sys.posix.fcntl : open, O_RDWR, O_CREAT, O_TRUNC;
import core.sys.posix.sys.mman : mmap, munmap, PROT_READ, PROT_WRITE, MAP_SHARED, MAP_FAILED;
import core.sys.posix.sys.stat : fstat, stat, stat_t, fchmod;
import core.sys.posix.unistd : close, ftruncate, unlink;
import core.volatile : volatileLoad, volatileStore;

import mech.abi.shm;
import mech.abi.motion;
import core.cia402 : DriveCommandInput, Cia402WireIn;
import core.raw_link : elapsedNsWrapSafe, monotonicNs;

enum ShmAttachOutcome : ubyte {
    ok           = 0,
    invalidPath  = 1,
    openFailed   = 2,
    statFailed   = 3,
    sizeTooSmall = 4,
    mmapFailed   = 5,
    badHeader    = 6,
}

const(char)* shmAttachOutcomeLabel(ShmAttachOutcome o) nothrow @nogc pure {
    final switch (o) {
        case ShmAttachOutcome.ok:           return "ok".ptr;
        case ShmAttachOutcome.invalidPath:  return "invalid_path".ptr;
        case ShmAttachOutcome.openFailed:   return "open_failed".ptr;
        case ShmAttachOutcome.statFailed:   return "fstat_failed".ptr;
        case ShmAttachOutcome.sizeTooSmall: return "size_too_small".ptr;
        case ShmAttachOutcome.mmapFailed:   return "mmap_failed".ptr;
        case ShmAttachOutcome.badHeader:    return "bad_shm_header".ptr;
    }
}

enum ubyte DIAG_SEV_INFO  = 0;
enum ubyte DIAG_SEV_WARN  = 1;
enum ubyte DIAG_SEV_ERROR = 2;

enum size_t MOTION_DIAG_RING_CAP = 64;

struct MotionDiagEvent {
    shared uint seq     = 0U; // odd = writing, even = committed
    ulong       tsNs    = 0UL;
    ubyte       sev     = DIAG_SEV_INFO;
    ubyte       nodeId  = 0;
    ushort      code    = 0;
    char[16]    busId   = 0;
    ubyte       busLen  = 0;
    char[96]    msg     = 0;
    ubyte       msgLen  = 0;
}

struct MotionDiagRing {
    MotionDiagEvent[MOTION_DIAG_RING_CAP] slots;
    shared uint wrIdx = 0U;
    shared uint rdIdx = 0U;

    /// Wait-free `@nogc nothrow` diagnostic enqueue; never blocks or allocates on cyclic threads.
    void enqueueNogc(ubyte sev, ushort code, const(char)[] busId, ubyte nodeId, const(char)[] msg) nothrow @nogc {
        const uint ticket = atomicOp!"+="(wrIdx, 1U) - 1U;
        auto ev = &slots[ticket & (MOTION_DIAG_RING_CAP - 1U)];
        const uint s0  = atomicLoad!(MemoryOrder.raw)(ev.seq);
        const uint odd = (s0 & 1U) != 0U ? s0 : (s0 + 1U);
        atomicStore!(MemoryOrder.rel)(ev.seq, odd);

        ev.tsNs   = monotonicNs();
        ev.sev    = sev;
        ev.nodeId = nodeId;
        ev.code   = code;

        const size_t bl = busId.length < (ev.busId.length - 1) ? busId.length : (ev.busId.length - 1);
        for (size_t i = 0; i < bl; ++i) ev.busId[i] = busId[i];
        ev.busId[bl] = 0;
        ev.busLen    = cast(ubyte)bl;

        const size_t ml = msg.length < (ev.msg.length - 1) ? msg.length : (ev.msg.length - 1);
        for (size_t i = 0; i < ml; ++i) ev.msg[i] = msg[i];
        ev.msg[ml] = 0;
        ev.msgLen  = cast(ubyte)ml;

        atomicStore!(MemoryOrder.rel)(ev.seq, odd + 1U);
    }

    /// Drain queued RT events from the non-RT housekeeping loop.
    uint drainToJournal(bool emitStderr = true) nothrow {
        uint drained = 0U;
        const uint wr = atomicLoad!(MemoryOrder.acq)(wrIdx);
        uint rd = atomicLoad!(MemoryOrder.acq)(rdIdx);
        if (wr - rd > cast(uint)MOTION_DIAG_RING_CAP) {
            rd = wr - cast(uint)MOTION_DIAG_RING_CAP;
        }
        while (rd != wr) {
            auto ev = &slots[rd & (MOTION_DIAG_RING_CAP - 1U)];
            char[16] bBuf = 0;
            char[96] mBuf = 0;
            ubyte bLen = 0, mLen = 0, sev = 0, nodeId = 0;
            ushort code = 0;
            bool ok = false;
            for (uint att = 0; att < 4U; ++att) {
                const uint s1 = atomicLoad!(MemoryOrder.acq)(ev.seq);
                if ((s1 & 1U) != 0U) continue;
                sev    = ev.sev;
                nodeId = ev.nodeId;
                code   = ev.code;
                bLen   = ev.busLen < bBuf.length ? ev.busLen : cast(ubyte)(bBuf.length - 1);
                mLen   = ev.msgLen < mBuf.length ? ev.msgLen : cast(ubyte)(mBuf.length - 1);
                for (size_t i = 0; i < bLen; ++i) bBuf[i] = ev.busId[i];
                for (size_t i = 0; i < mLen; ++i) mBuf[i] = ev.msg[i];
                if (atomicLoad!(MemoryOrder.acq)(ev.seq) == s1) {
                    ok = true;
                    break;
                }
            }
            rd++;
            atomicStore!(MemoryOrder.rel)(rdIdx, rd);
            if (ok && emitStderr) {
                const(char)* lvl = sev == DIAG_SEV_ERROR ? "ERR".ptr
                                 : (sev == DIAG_SEV_WARN ? "WARN".ptr : "INFO".ptr);
                fprintf(stderr, "[mech-motiond][%s][%.*s#%u code=0x%04X] %.*s\n",
                    lvl,
                    cast(int)bLen, bBuf.ptr,
                    cast(uint)nodeId,
                    cast(uint)code,
                    cast(int)mLen, mBuf.ptr);
                fflush(stderr);
            }
            drained++;
        }
        return drained;
    }
}

__gshared MotionDiagRing g_motion_diag_ring;

/// Pre-resolved slot indices for bus health under `MOTION.<BUS>.*`.
struct BusHealthSlotCache {
    int sHeartbeat     = -1;
    int sBusUp         = -1;
    int sSlaveCount    = -1;
    int sWkcExpected   = -1;
    int sWkcActual     = -1;
    int sCycleJitterUs = -1;
}

/// Pre-resolved slot indices for one axis under `MOTION.[<BUS>.]AXIS<idx>.*`.
struct AxisSlotCache {
    // Command slots (read_only = 0)
    int sControlword   = -1;
    int sManualLease   = -1;
    int sEnable        = -1;
    int sFaultReset    = -1;
    int sJogFwd        = -1;
    int sJogRev        = -1;
    int sMoveAbs       = -1;
    int sHome          = -1;
    int sQuickStop     = -1;
    int sMode          = -1;
    int sTargetPos     = -1;
    int sTargetVel     = -1;
    int sJogVel        = -1;
    int sProfileVel    = -1;
    int sAccel         = -1;
    int sDecel         = -1;
    int sDoutMask      = -1;
    int sOut1Cmd       = -1;
    int sOut2Cmd       = -1;

    // Feedback / Telemetry slots (read_only = 1)
    int sStatusword    = -1;
    int sReady         = -1;
    int sEnabled       = -1;
    int sFault         = -1;
    int sTargetReached = -1;
    int sErrorCode     = -1;
    int sActualPos     = -1;
    int sActualVel     = -1;
    int sActualTorque  = -1;
    int sDinMask       = -1;
    int sDigitalInputs = -1;
    int sIn3           = -1;
    int sIn4           = -1;
    int sIn5           = -1;
    int sIn6           = -1;
    int sOut1          = -1;
    int sOut2          = -1;
    int sBusOnline     = -1;

    void resetAll() nothrow @nogc pure {
        this = AxisSlotCache.init;
    }
}

/// Per-bus SHM bridge state with `O(1)` `schema_gen` verification.
struct ShmBusBridge {
    char[16]           busId                    = 0;
    size_t             busIdLen                 = 0;
    uint               axisCount                = 0;
    bool               bindDefaultAxisNamespace = false;
    bool               usingDefaultAxisSlots    = false;
    int                sPlcReady                = -1;
    BusHealthSlotCache busSlots;
    BusHealthSlotCache compatBusSlots;
    AxisSlotCache[MOTION_MAX_AXES] axes;
    uint[MOTION_MAX_AXES] bootGen               = 0x100U;
    uint               disarmGen                = 0x200U;
    uint               resolvedSchemaGen        = uint.max;
    const(void)*       resolvedShmPtr           = null;
    ulong              leaseTimeoutNs           = 250_000_000UL;
    bool               leaseTripped             = false;
    bool               everSawActiveHb          = false;

    void configure(const(char)[] rawBusId, uint nAxes, uint leaseMs = 250U) nothrow @nogc pure {
        busIdLen = normalizeMotionBusId(busId, rawBusId);
        axisCount = nAxes <= MOTION_MAX_AXES ? nAxes : cast(uint)MOTION_MAX_AXES;
        leaseTimeoutNs = cast(ulong)(leaseMs >= 20U ? leaseMs : 250U) * 1_000_000UL;
        usingDefaultAxisSlots = isDefaultEcatBus(busId[0 .. busIdLen]);
        sPlcReady      = -1;
        busSlots       = BusHealthSlotCache.init;
        compatBusSlots = BusHealthSlotCache.init;
        for (uint i = 0; i < MOTION_MAX_AXES; ++i) {
            axes[i].resetAll();
            bootGen[i] = 0x100U + i * 17U;
        }
        disarmGen         = 0x200U;
        resolvedSchemaGen = uint.max;
        resolvedShmPtr    = null;
        leaseTripped      = false;
        everSawActiveHb   = false;
    }

    const(char)[] busSlice() const return nothrow @nogc pure {
        return busId[0 .. busIdLen];
    }

    void bumpDisarmGen() nothrow @nogc pure {
        disarmGen++;
        if (disarmGen <= 1U) disarmGen = 2U;
    }

    void bumpAxisBootGen(uint axIdx) nothrow @nogc pure {
        if (axIdx >= MOTION_MAX_AXES) return;
        bootGen[axIdx]++;
        if (bootGen[axIdx] <= 1U) bootGen[axIdx] = 2U;
    }
}

/// Attached `/dev/shm/mech_gvl` handle (guest attach in production, ephemeral arena in `--selftest`).
struct ShmArenaHandle {
    MechShmLayout*   shm         = null;
    int              fd          = -1;
    ulong            inode       = 0;
    size_t           mappedBytes = 0;
    ShmAttachOutcome lastOutcome = ShmAttachOutcome.invalidPath;
    int              lastErrno   = 0;
    char[192]        shmPath     = 0;
    size_t           pathLen     = 0;
    bool             ownsUnlink  = false;

    bool isAttached() const nothrow @nogc pure {
        return shm !is null;
    }

    /// Pre-fault all 4 KiB pages of the mapped arena before entering cyclic real-time execution.
    void warmArenaPagesNogc() nothrow @nogc {
        if (shm is null) return;
        auto base = cast(ubyte*)shm;
        for (size_t off = 0; off < MECH_SHM_TOTAL_BYTES; off += 4096) {
            volatileStore(base + off, volatileLoad(base + off));
        }
    }

    /// Non-RT housekeeping check: returns false if the underlying `/dev/shm/mech_gvl` was unlinked or replaced by `rename()`.
    bool isLiveInodeCurrentNogc() const nothrow @nogc {
        if (shm is null || pathLen == 0) return false;
        stat_t st;
        if (stat(shmPath.ptr, &st) != 0) return false;
        return cast(ulong)st.st_ino == inode && st.st_size >= cast(typeof(st.st_size))MECH_SHM_TOTAL_BYTES;
    }

    /// Production guest-only attach (`O_RDWR` without `O_CREAT`, compatible with `fs.protected_regular = 2`).
    bool attachGuestNogc(const(char)[] path) nothrow @nogc {
        detachNogc();
        lastErrno = 0;
        if (path.length == 0 || path.length >= shmPath.length) {
            lastOutcome = ShmAttachOutcome.invalidPath;
            return false;
        }
        for (size_t i = 0; i < path.length; ++i) shmPath[i] = path[i];
        shmPath[path.length] = 0;
        pathLen = path.length;

        int f = open(shmPath.ptr, O_RDWR | LINUX_O_CLOEXEC);
        if (f < 0) {
            lastErrno   = errno;
            lastOutcome = ShmAttachOutcome.openFailed;
            return false;
        }

        stat_t st;
        if (fstat(f, &st) != 0) {
            lastErrno   = errno;
            lastOutcome = ShmAttachOutcome.statFailed;
            close(f);
            return false;
        }
        if (st.st_size < cast(typeof(st.st_size))MECH_SHM_TOTAL_BYTES) {
            lastOutcome = ShmAttachOutcome.sizeTooSmall;
            close(f);
            return false;
        }

        void* p = mmap(null, MECH_SHM_TOTAL_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
        if (p is null || p is MAP_FAILED) {
            lastErrno   = errno;
            lastOutcome = ShmAttachOutcome.mmapFailed;
            close(f);
            return false;
        }
        if (shmValidateAttach(p, cast(size_t)st.st_size, false) != ShmReadStatus.ok) {
            lastOutcome = ShmAttachOutcome.badHeader;
            munmap(p, MECH_SHM_TOTAL_BYTES);
            close(f);
            return false;
        }

        shm         = cast(MechShmLayout*)p;
        fd          = f;
        inode       = cast(ulong)st.st_ino;
        mappedBytes = MECH_SHM_TOTAL_BYTES;
        lastOutcome = ShmAttachOutcome.ok;
        ownsUnlink  = false;
        warmArenaPagesNogc();
        return true;
    }

    /// Create an isolated ephemeral SHM segment strictly for `--selftest` (never touches live `/dev/shm/mech_gvl`).
    bool createIsolatedForSelftestNogc(const(char)[] path) nothrow @nogc {
        detachNogc();
        if (path.length == 0 || path.length >= shmPath.length) return false;
        if (path == DEFAULT_MECH_GVL_PATH) return false; // Hard guard: never clobber live backplane

        for (size_t i = 0; i < path.length; ++i) shmPath[i] = path[i];
        shmPath[path.length] = 0;
        pathLen = path.length;

        int f = open(shmPath.ptr, O_RDWR | O_CREAT | O_TRUNC | LINUX_O_CLOEXEC, 384 /* 0600 */);
        if (f < 0) return false;
        fchmod(f, 384 /* 0600 */);
        if (ftruncate(f, MECH_SHM_TOTAL_BYTES) != 0) {
            close(f);
            unlink(shmPath.ptr);
            return false;
        }

        void* p = mmap(null, MECH_SHM_TOTAL_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
        if (p is null || p is MAP_FAILED) {
            close(f);
            unlink(shmPath.ptr);
            return false;
        }

        stat_t st;
        fstat(f, &st);

        auto layout = cast(MechShmLayout*)p;
        memset(layout, 0, MECH_SHM_TOTAL_BYTES);
        shmStampHeaderMetadata(&layout.header);
        atomicStore!(MemoryOrder.rel)(layout.header.schema_gen, 1U);

        shm         = layout;
        fd          = f;
        inode       = cast(ulong)st.st_ino;
        mappedBytes = MECH_SHM_TOTAL_BYTES;
        lastOutcome = ShmAttachOutcome.ok;
        ownsUnlink  = true;
        warmArenaPagesNogc();
        return true;
    }

    void detachNogc() nothrow @nogc {
        if (shm !is null) {
            munmap(shm, MECH_SHM_TOTAL_BYTES);
            shm = null;
        }
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
        if (ownsUnlink && pathLen > 0) {
            unlink(shmPath.ptr);
            ownsUnlink = false;
        }
        inode       = 0;
        mappedBytes = 0;
        pathLen     = 0;
    }
}

private bool slotMatchesMotionPfxSfxNogc(
    const(MechShmLayout)* shm,
    uint count,
    int slotIdx,
    const(char)[] pfx,
    const(char)[] sfx
) nothrow @nogc {
    if (slotIdx < 0 || cast(uint)slotIdx >= count) return false;
    const(ShmVarSlot)* sl = &shm.globals[slotIdx];
    if (!shmAsciiEqualsCI(shmFixedCStrSlice(sl.family), MOTION_FAMILY)) return false;
    const(char)[] sn = shmFixedCStrSlice(sl.name);
    if (sn.length != pfx.length + sfx.length) return false;
    return shmAsciiEqualsCI(sn[0 .. pfx.length], pfx) && shmAsciiEqualsCI(sn[pfx.length .. $], sfx);
}

private size_t buildBusPrefixNogc(ref char[24] buf, const(char)[] busId) nothrow @nogc pure {
    foreach (ref c; buf) c = 0;
    char[16] clean = 0;
    const size_t bl = normalizeMotionBusId(clean, busId);
    size_t p = 0;
    for (size_t i = 0; i < bl && p + 2 < buf.length; ++i) buf[p++] = clean[i];
    buf[p++] = '.';
    return p;
}

private size_t buildAxisPrefixNogc(ref char[32] buf, const(char)[] busId, uint axisIdx, bool forceDefaultAxis = false) nothrow @nogc pure {
    foreach (ref c; buf) c = 0;
    size_t p = 0;
    if (!forceDefaultAxis && !isDefaultEcatBus(busId)) {
        char[16] clean = 0;
        const size_t bl = normalizeMotionBusId(clean, busId);
        for (size_t i = 0; i < bl && p + 10 < buf.length; ++i) buf[p++] = clean[i];
        buf[p++] = '.';
    }
    buf[p++] = 'A';
    buf[p++] = 'X';
    buf[p++] = 'I';
    buf[p++] = 'S';
    if (axisIdx >= 10U) buf[p++] = cast(char)('0' + ((axisIdx / 10U) % 10U));
    buf[p++] = cast(char)('0' + (axisIdx % 10U));
    buf[p++] = '.';
    return p;
}

/// Tier-1 `O(1)` verification when `schema_gen` bumps via append without moving existing slots.
private bool verifyBusSlotsStillValidNogc(const(MechShmLayout)* shm, uint count, const ref ShmBusBridge br) nothrow @nogc {
    if (br.sPlcReady >= 0) {
        if (cast(uint)br.sPlcReady >= count) return false;
        const auto psl = &shm.globals[br.sPlcReady];
        if (!shmAsciiEqualsCI(shmFixedCStrSlice(psl.family), "SYSTEM") ||
            !shmAsciiEqualsCI(shmFixedCStrSlice(psl.name), "plc_ready")) {
            return false;
        }
    }

    char[24] busPfxBuf = 0;
    const size_t bLen = buildBusPrefixNogc(busPfxBuf, br.busSlice());
    const(char)[] busPfx = busPfxBuf[0 .. bLen];

    if (!slotMatchesMotionPfxSfxNogc(shm, count, br.busSlots.sHeartbeat,     busPfx, BUS_SUFFIX_HEARTBEAT))       return false;
    if (!slotMatchesMotionPfxSfxNogc(shm, count, br.busSlots.sBusUp,         busPfx, BUS_SUFFIX_BUS_UP))          return false;
    if (!slotMatchesMotionPfxSfxNogc(shm, count, br.busSlots.sSlaveCount,    busPfx, BUS_SUFFIX_SLAVE_COUNT))     return false;
    if (!slotMatchesMotionPfxSfxNogc(shm, count, br.busSlots.sWkcExpected,   busPfx, BUS_SUFFIX_WKC_EXPECTED))    return false;
    if (!slotMatchesMotionPfxSfxNogc(shm, count, br.busSlots.sWkcActual,     busPfx, BUS_SUFFIX_WKC_ACTUAL))      return false;
    if (!slotMatchesMotionPfxSfxNogc(shm, count, br.busSlots.sCycleJitterUs, busPfx, BUS_SUFFIX_CYCLE_JITTER_US)) return false;

    for (uint a = 0; a < br.axisCount; ++a) {
        char[32] axPfxBuf = 0;
        const size_t aLen = buildAxisPrefixNogc(axPfxBuf, br.busSlice(), a, br.usingDefaultAxisSlots);
        const(char)[] axPfx = axPfxBuf[0 .. aLen];
        const auto ax = &br.axes[a];

        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sControlword,   axPfx, "Controlword"))          return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sManualLease,   axPfx, AXIS_SUFFIX_MANUAL_LEASE)) return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sEnable,        axPfx, AXIS_SUFFIX_ENABLE))       return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sFaultReset,    axPfx, AXIS_SUFFIX_FAULT_RESET))  return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sJogFwd,        axPfx, AXIS_SUFFIX_JOG_FWD))      return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sJogRev,        axPfx, AXIS_SUFFIX_JOG_REV))      return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sMoveAbs,       axPfx, AXIS_SUFFIX_MOVE_ABS))     return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sHome,          axPfx, AXIS_SUFFIX_HOME))         return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sQuickStop,     axPfx, AXIS_SUFFIX_QUICK_STOP))   return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sMode,          axPfx, AXIS_SUFFIX_MODE))         return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sTargetPos,     axPfx, AXIS_SUFFIX_TARGET_POS))   return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sTargetVel,     axPfx, "TargetVel"))             return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sJogVel,        axPfx, AXIS_SUFFIX_JOG_VEL))      return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sProfileVel,    axPfx, AXIS_SUFFIX_PROFILE_VEL))  return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sAccel,         axPfx, AXIS_SUFFIX_ACCEL))        return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sDecel,         axPfx, AXIS_SUFFIX_DECEL))        return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sDoutMask,      axPfx, AXIS_SUFFIX_DOUT_MASK))    return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sOut1Cmd,       axPfx, AXIS_SUFFIX_OUT1_CMD))     return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sOut2Cmd,       axPfx, AXIS_SUFFIX_OUT2_CMD))     return false;

        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sStatusword,    axPfx, AXIS_SUFFIX_STATUSWORD))     return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sReady,         axPfx, AXIS_SUFFIX_READY))          return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sEnabled,       axPfx, AXIS_SUFFIX_ENABLED))        return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sFault,         axPfx, AXIS_SUFFIX_FAULT))          return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sTargetReached, axPfx, AXIS_SUFFIX_TARGET_REACHED)) return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sErrorCode,     axPfx, AXIS_SUFFIX_ERROR_CODE))     return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sActualPos,     axPfx, AXIS_SUFFIX_ACTUAL_POS))     return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sActualVel,     axPfx, AXIS_SUFFIX_ACTUAL_VEL))     return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sActualTorque,  axPfx, "ActualTorque"))             return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sDinMask,       axPfx, AXIS_SUFFIX_DIN_MASK))       return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sDigitalInputs, axPfx, "DigitalInputs"))            return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sIn3,           axPfx, AXIS_SUFFIX_IN3))            return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sIn4,           axPfx, AXIS_SUFFIX_IN4))            return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sIn5,           axPfx, AXIS_SUFFIX_IN5))            return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sIn6,           axPfx, AXIS_SUFFIX_IN6))            return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sOut1,          axPfx, AXIS_SUFFIX_OUT1))           return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sOut2,          axPfx, AXIS_SUFFIX_OUT2))           return false;
        if (!slotMatchesMotionPfxSfxNogc(shm, count, ax.sBusOnline,     axPfx, "BusOnline"))                return false;
    }
    return true;
}

private void assignAxisSuffixIndexNogc(ref AxisSlotCache ax, const(char)[] sfx, int idx) nothrow @nogc {
    switch (sfx.length) {
        case 3:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_IN3))      ax.sIn3 = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_IN4)) ax.sIn4 = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_IN5)) ax.sIn5 = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_IN6)) ax.sIn6 = idx;
            break;
        case 4:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_HOME))      ax.sHome = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_MODE)) ax.sMode = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_OUT1)) ax.sOut1 = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_OUT2)) ax.sOut2 = idx;
            break;
        case 5:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_ACCEL))      ax.sAccel = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_DECEL)) ax.sDecel = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_READY)) ax.sReady = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_FAULT)) ax.sFault = idx;
            break;
        case 6:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_ENABLE))       ax.sEnable = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_JOG_FWD)) ax.sJogFwd = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_JOG_REV)) ax.sJogRev = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_JOG_VEL)) ax.sJogVel = idx;
            break;
        case 7:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_MOVE_ABS))      ax.sMoveAbs  = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_ENABLED))  ax.sEnabled  = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_OUT1_CMD)) ax.sOut1Cmd  = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_OUT2_CMD)) ax.sOut2Cmd  = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_DIN_MASK)) ax.sDinMask  = idx;
            break;
        case 8:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_DOUT_MASK)) ax.sDoutMask = idx;
            break;
        case 9:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_QUICK_STOP))      ax.sQuickStop = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_TARGET_POS)) ax.sTargetPos = idx;
            else if (shmAsciiEqualsCI(sfx, "TargetVel"))            ax.sTargetVel = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_ERROR_CODE)) ax.sErrorCode = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_ACTUAL_POS)) ax.sActualPos = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_ACTUAL_VEL)) ax.sActualVel = idx;
            else if (shmAsciiEqualsCI(sfx, "BusOnline"))            ax.sBusOnline = idx;
            break;
        case 10:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_FAULT_RESET))      ax.sFaultReset = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_PROFILE_VEL)) ax.sProfileVel = idx;
            else if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_STATUSWORD))  ax.sStatusword = idx;
            break;
        case 11:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_MANUAL_LEASE)) ax.sManualLease = idx;
            else if (shmAsciiEqualsCI(sfx, "Controlword"))       ax.sControlword = idx;
            break;
        case 12:
            if (shmAsciiEqualsCI(sfx, "ActualTorque")) ax.sActualTorque = idx;
            break;
        case 13:
            if (shmAsciiEqualsCI(sfx, AXIS_SUFFIX_TARGET_REACHED)) ax.sTargetReached = idx;
            else if (shmAsciiEqualsCI(sfx, "DigitalInputs"))       ax.sDigitalInputs = idx;
            break;
        default:
            break;
    }
}

private int ensureMotionSlotNogc(
    MechShmLayout* shm,
    ref int cachedIdx,
    const(char)[] pfx,
    const(char)[] sfx,
    ubyte varType,
    bool readOnly,
    double initNum,
    long initInt,
    const(char)[] initStr,
    ulong nowNs,
    ref bool allocatedAny
) nothrow @nogc {
    if (cachedIdx >= 0) return cachedIdx;

    char[48] shortName = 0;
    size_t p = 0;
    for (size_t i = 0; i < pfx.length && p + 1 < shortName.length; ++i) shortName[p++] = pfx[i];
    for (size_t i = 0; i < sfx.length && p + 1 < shortName.length; ++i) shortName[p++] = sfx[i];
    shortName[p] = 0;

    // Re-check in case another bus thread just appended it
    uint curCnt = atomicLoad!(MemoryOrder.acq)(shm.header.num_globals);
    if (curCnt > MECH_MAX_GLOBALS) curCnt = MECH_MAX_GLOBALS;
    for (uint i = 0; i < curCnt; ++i) {
        const(ShmVarSlot)* sl = &shm.globals[i];
        if (shmAsciiEqualsCI(shmFixedCStrSlice(sl.family), MOTION_FAMILY) &&
            shmAsciiEqualsCI(shmFixedCStrSlice(sl.name), shortName[0 .. p])) {
            cachedIdx = cast(int)i;
            return cachedIdx;
        }
    }

    for (;;) {
        uint oldN = atomicLoad!(MemoryOrder.acq)(shm.header.num_globals);
        if (oldN >= MECH_MAX_GLOBALS) return -1;
        if (cas(&shm.header.num_globals, oldN, oldN + 1U)) {
            auto sl = &shm.globals[oldN];
            shmBeginSlotWrite(sl);
            shmCopyFixedStr(sl.family, MOTION_FAMILY);
            shmCopyFixedStr(sl.name, shortName[0 .. p]);
            sl.var_type    = varType;
            sl.dirty       = 0;
            sl.quality     = GVL_QUALITY_GOOD;
            sl.persistent  = 0;
            sl.is_time_str = 0;
            sl.read_only   = readOnly ? 1 : 0;
            shmVolatileStoreDouble(&sl.num_val, initNum);
            shmVolatileStoreLong(&sl.int_val, initInt);
            shmCopyFixedStr(sl.str_val, initStr);
            volatileStore(&sl.updated_ns, nowNs);
            shmEndSlotWrite(sl);
            allocatedAny = true;
            cachedIdx    = cast(int)oldN;
            return cachedIdx;
        }
    }
}

/// Two-tier `@nogc nothrow` slot binder: `O(1)` verification on `schema_gen` append, single-pass `O(num_globals)` on cold/compaction.
bool ensureBusSlotsBoundNogc(MechShmLayout* shm, ref ShmBusBridge br, ulong nowNs) nothrow @nogc {
    if (shm is null) return false;
    const uint curGen = atomicLoad!(MemoryOrder.acq)(shm.header.schema_gen);
    if (br.resolvedShmPtr is shm && br.resolvedSchemaGen == curGen) return true;

    uint count = atomicLoad!(MemoryOrder.acq)(shm.header.num_globals);
    if (count > MECH_MAX_GLOBALS) count = MECH_MAX_GLOBALS;

    if (br.resolvedShmPtr is shm && br.resolvedSchemaGen != uint.max) {
        if (verifyBusSlotsStillValidNogc(shm, count, br)) {
            br.resolvedSchemaGen = curGen;
            return true;
        }
    }

    br.sPlcReady      = -1;
    br.busSlots       = BusHealthSlotCache.init;
    br.compatBusSlots = BusHealthSlotCache.init;
    for (uint a = 0; a < br.axisCount; ++a) br.axes[a].resetAll();

    char[24] busPfxBuf = 0;
    const size_t bLen = buildBusPrefixNogc(busPfxBuf, br.busSlice());
    const(char)[] busPfx = busPfxBuf[0 .. bLen];

    // Determine whether this bus binds `MOTION.AXIS<n>.*` directly (true for `ECAT`, OR when `bindDefaultAxisNamespace`
    // is enabled on the primary active bus and the loaded Studio cartridge does not define explicit `MOTION.<BUS>.AXIS0.*` slots).
    bool useDefaultAxes = isDefaultEcatBus(br.busSlice());
    if (!useDefaultAxes && br.bindDefaultAxisNamespace) {
        char[32] explicitAx0Buf = 0;
        const size_t expLen = buildAxisPrefixNogc(explicitAx0Buf, br.busSlice(), 0, false);
        bool hasExplicitBusAxis0 = false;
        for (uint i = 0; i < count; ++i) {
            const(ShmVarSlot)* sl = &shm.globals[i];
            if (!shmAsciiEqualsCI(shmFixedCStrSlice(sl.family), MOTION_FAMILY)) continue;
            const(char)[] sn = shmFixedCStrSlice(sl.name);
            if (sn.length > expLen && shmAsciiEqualsCI(sn[0 .. expLen], explicitAx0Buf[0 .. expLen])) {
                hasExplicitBusAxis0 = true;
                break;
            }
        }
        useDefaultAxes = !hasExplicitBusAxis0;
    }
    br.usingDefaultAxisSlots = useDefaultAxes;

    char[32][MOTION_MAX_AXES] axPfxBufs;
    size_t[MOTION_MAX_AXES]   axPfxLens;
    for (uint a = 0; a < br.axisCount; ++a) {
        axPfxLens[a] = buildAxisPrefixNogc(axPfxBufs[a], br.busSlice(), a, useDefaultAxes);
    }

    enum string ecatCompatPfx = "ECAT.";

    // Single streaming pass over `shm.globals[0 .. count]`
    for (uint i = 0; i < count; ++i) {
        const(ShmVarSlot)* sl = &shm.globals[i];
        const(char)[] sf = shmFixedCStrSlice(sl.family);
        const(char)[] sn = shmFixedCStrSlice(sl.name);

        if (shmAsciiEqualsCI(sf, "SYSTEM")) {
            if (shmAsciiEqualsCI(sn, "plc_ready")) br.sPlcReady = cast(int)i;
            continue;
        }
        if (!shmAsciiEqualsCI(sf, MOTION_FAMILY)) continue;

        if (sn.length > bLen && shmAsciiEqualsCI(sn[0 .. bLen], busPfx)) {
            const(char)[] sfx = sn[bLen .. $];
            if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_HEARTBEAT))            { br.busSlots.sHeartbeat     = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_BUS_UP))          { br.busSlots.sBusUp         = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_SLAVE_COUNT))     { br.busSlots.sSlaveCount    = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_WKC_EXPECTED))    { br.busSlots.sWkcExpected   = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_WKC_ACTUAL))      { br.busSlots.sWkcActual     = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_CYCLE_JITTER_US)) { br.busSlots.sCycleJitterUs = cast(int)i; continue; }
        } else if (useDefaultAxes && !isDefaultEcatBus(br.busSlice()) &&
                   sn.length > ecatCompatPfx.length && shmAsciiEqualsCI(sn[0 .. ecatCompatPfx.length], ecatCompatPfx)) {
            const(char)[] sfx = sn[ecatCompatPfx.length .. $];
            if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_HEARTBEAT))            { br.compatBusSlots.sHeartbeat     = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_BUS_UP))          { br.compatBusSlots.sBusUp         = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_SLAVE_COUNT))     { br.compatBusSlots.sSlaveCount    = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_WKC_EXPECTED))    { br.compatBusSlots.sWkcExpected   = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_WKC_ACTUAL))      { br.compatBusSlots.sWkcActual     = cast(int)i; continue; }
            else if (shmAsciiEqualsCI(sfx, BUS_SUFFIX_CYCLE_JITTER_US)) { br.compatBusSlots.sCycleJitterUs = cast(int)i; continue; }
        }

        for (uint a = 0; a < br.axisCount; ++a) {
            const size_t aLen = axPfxLens[a];
            if (sn.length > aLen && shmAsciiEqualsCI(sn[0 .. aLen], axPfxBufs[a][0 .. aLen])) {
                assignAxisSuffixIndexNogc(br.axes[a], sn[aLen .. $], cast(int)i);
                break;
            }
        }
    }

    bool allocatedAny = false;
    ensureMotionSlotNogc(shm, br.busSlots.sHeartbeat,     busPfx, BUS_SUFFIX_HEARTBEAT,       GVL_TYPE_INT,   true,  0.0, 0, "0",     nowNs, allocatedAny);
    ensureMotionSlotNogc(shm, br.busSlots.sBusUp,         busPfx, BUS_SUFFIX_BUS_UP,          GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
    ensureMotionSlotNogc(shm, br.busSlots.sSlaveCount,    busPfx, BUS_SUFFIX_SLAVE_COUNT,     GVL_TYPE_INT,   true,  0.0, 0, "0",     nowNs, allocatedAny);
    ensureMotionSlotNogc(shm, br.busSlots.sWkcExpected,   busPfx, BUS_SUFFIX_WKC_EXPECTED,    GVL_TYPE_INT,   true,  0.0, 0, "0",     nowNs, allocatedAny);
    ensureMotionSlotNogc(shm, br.busSlots.sWkcActual,     busPfx, BUS_SUFFIX_WKC_ACTUAL,      GVL_TYPE_INT,   true,  0.0, 0, "0",     nowNs, allocatedAny);
    ensureMotionSlotNogc(shm, br.busSlots.sCycleJitterUs, busPfx, BUS_SUFFIX_CYCLE_JITTER_US, GVL_TYPE_FLOAT, true,  0.0, 0, "0",     nowNs, allocatedAny);

    for (uint a = 0; a < br.axisCount; ++a) {
        const(char)[] axPfx = axPfxBufs[a][0 .. axPfxLens[a]];
        auto ax = &br.axes[a];

        ensureMotionSlotNogc(shm, ax.sControlword,   axPfx, "Controlword",             GVL_TYPE_INT,   false, 0.0,       0,       "0",      nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sManualLease,   axPfx, AXIS_SUFFIX_MANUAL_LEASE,  GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sEnable,        axPfx, AXIS_SUFFIX_ENABLE,        GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sFaultReset,    axPfx, AXIS_SUFFIX_FAULT_RESET,   GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sJogFwd,        axPfx, AXIS_SUFFIX_JOG_FWD,       GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sJogRev,        axPfx, AXIS_SUFFIX_JOG_REV,       GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sMoveAbs,       axPfx, AXIS_SUFFIX_MOVE_ABS,      GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sHome,          axPfx, AXIS_SUFFIX_HOME,          GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sQuickStop,     axPfx, AXIS_SUFFIX_QUICK_STOP,     GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sMode,          axPfx, AXIS_SUFFIX_MODE,          GVL_TYPE_INT,   false, 3.0,       3,       "3",      nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sTargetPos,     axPfx, AXIS_SUFFIX_TARGET_POS,    GVL_TYPE_FLOAT, false, 0.0,       0,       "0",      nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sTargetVel,     axPfx, "TargetVel",               GVL_TYPE_FLOAT, false, 0.0,       0,       "0",      nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sJogVel,        axPfx, AXIS_SUFFIX_JOG_VEL,       GVL_TYPE_FLOAT, false, 2000.0,    2000,    "2000",   nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sProfileVel,    axPfx, AXIS_SUFFIX_PROFILE_VEL,   GVL_TYPE_FLOAT, false, 20000.0,   20000,   "20000",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sAccel,         axPfx, AXIS_SUFFIX_ACCEL,         GVL_TYPE_FLOAT, false, 100000.0,  100000,  "100000", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sDecel,         axPfx, AXIS_SUFFIX_DECEL,         GVL_TYPE_FLOAT, false, 100000.0,  100000,  "100000", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sDoutMask,      axPfx, AXIS_SUFFIX_DOUT_MASK,     GVL_TYPE_INT,   false, 0.0,       0,       "0",      nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sOut1Cmd,       axPfx, AXIS_SUFFIX_OUT1_CMD,      GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sOut2Cmd,       axPfx, AXIS_SUFFIX_OUT2_CMD,      GVL_TYPE_BOOL,  false, 0.0,       0,       "false",  nowNs, allocatedAny);

        ensureMotionSlotNogc(shm, ax.sStatusword,    axPfx, AXIS_SUFFIX_STATUSWORD,     GVL_TYPE_INT,   true,  0.0, 0, "0",     nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sReady,         axPfx, AXIS_SUFFIX_READY,          GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sEnabled,       axPfx, AXIS_SUFFIX_ENABLED,        GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sFault,         axPfx, AXIS_SUFFIX_FAULT,          GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sTargetReached, axPfx, AXIS_SUFFIX_TARGET_REACHED, GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sErrorCode,     axPfx, AXIS_SUFFIX_ERROR_CODE,     GVL_TYPE_INT,   true,  0.0, 0, "0",     nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sActualPos,     axPfx, AXIS_SUFFIX_ACTUAL_POS,     GVL_TYPE_FLOAT, true,  0.0, 0, "0",     nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sActualVel,     axPfx, AXIS_SUFFIX_ACTUAL_VEL,     GVL_TYPE_FLOAT, true,  0.0, 0, "0",     nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sActualTorque,  axPfx, "ActualTorque",             GVL_TYPE_FLOAT, true,  0.0, 0, "0",     nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sDinMask,       axPfx, AXIS_SUFFIX_DIN_MASK,       GVL_TYPE_INT,   true,  0.0, 0, "0",     nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sDigitalInputs, axPfx, "DigitalInputs",            GVL_TYPE_INT,   true,  0.0, 0, "0",     nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sIn3,           axPfx, AXIS_SUFFIX_IN3,            GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sIn4,           axPfx, AXIS_SUFFIX_IN4,            GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sIn5,           axPfx, AXIS_SUFFIX_IN5,            GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sIn6,           axPfx, AXIS_SUFFIX_IN6,            GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sOut1,          axPfx, AXIS_SUFFIX_OUT1,           GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sOut2,          axPfx, AXIS_SUFFIX_OUT2,           GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);
        ensureMotionSlotNogc(shm, ax.sBusOnline,     axPfx, "BusOnline",                GVL_TYPE_BOOL,  true,  0.0, 0, "false", nowNs, allocatedAny);

        if (ax.sReady >= 0) {
            shmWriteSlotAuxU32(&shm.globals[ax.sReady], br.bootGen[a]);
        }
    }

    if (br.busSlots.sSlaveCount >= 0) {
        shmWriteSlotAuxU32(&shm.globals[br.busSlots.sSlaveCount], br.disarmGen);
    }
    if (br.compatBusSlots.sSlaveCount >= 0) {
        shmWriteSlotAuxU32(&shm.globals[br.compatBusSlots.sSlaveCount], br.disarmGen);
    }

    if (allocatedAny) {
        atomicOp!"+="(shm.header.schema_gen, 1U);
    }
    br.resolvedShmPtr    = shm;
    br.resolvedSchemaGen = atomicLoad!(MemoryOrder.acq)(shm.header.schema_gen);
    return true;
}

private void formatInt64ToFixedStrNogc(ref char[240] dst, long val) nothrow @nogc pure {
    size_t p = 0;
    ulong u;
    if (val < 0) {
        dst[p++] = '-';
        u = cast(ulong)(-(val + 1L)) + 1UL;
    } else {
        u = cast(ulong)val;
    }
    if (u == 0UL) {
        dst[p++] = '0';
        dst[p]   = 0;
        return;
    }
    char[24] rev = void;
    size_t rp = 0;
    while (u > 0UL) {
        rev[rp++] = cast(char)('0' + (u % 10UL));
        u /= 10UL;
    }
    while (rp > 0) {
        dst[p++] = rev[--rp];
    }
    dst[p] = 0;
}

private void writeBoolSlotFastNogc(MechShmLayout* shm, int idx, bool val, ubyte qual, ulong nowNs) nothrow @nogc {
    if (shm is null || idx < 0) return;
    auto sl = &shm.globals[idx];
    if (atomicLoad!(MemoryOrder.acq)(sl.forced) != 0) return;
    const long iv = val ? 1L : 0L;
    const bool changed = (sl.int_val != iv) || (sl.quality != qual);
    shmBeginSlotWrite(sl);
    if (changed) {
        shmVolatileStoreLong(&sl.int_val, iv);
        shmVolatileStoreDouble(&sl.num_val, val ? 1.0 : 0.0);
        shmCopyFixedStr(sl.str_val, val ? "true" : "false");
        volatileStore(&sl.quality, qual);
    }
    volatileStore(&sl.updated_ns, nowNs);
    shmEndSlotWrite(sl);
}

private void writeIntSlotFastNogc(MechShmLayout* shm, int idx, long val, ubyte qual, ulong nowNs) nothrow @nogc {
    if (shm is null || idx < 0) return;
    auto sl = &shm.globals[idx];
    if (atomicLoad!(MemoryOrder.acq)(sl.forced) != 0) return;
    const bool valChanged = (sl.int_val != val);
    shmBeginSlotWrite(sl);
    if (valChanged || sl.quality != qual) {
        shmVolatileStoreLong(&sl.int_val, val);
        shmVolatileStoreDouble(&sl.num_val, cast(double)val);
        if (valChanged) formatInt64ToFixedStrNogc(sl.str_val, val);
        volatileStore(&sl.quality, qual);
    }
    volatileStore(&sl.updated_ns, nowNs);
    shmEndSlotWrite(sl);
}

private void writeFloatSlotFastNogc(MechShmLayout* shm, int idx, double val, ubyte qual, ulong nowNs) nothrow @nogc {
    if (shm is null || idx < 0) return;
    auto sl = &shm.globals[idx];
    if (atomicLoad!(MemoryOrder.acq)(sl.forced) != 0) return;
    const double clean = (isNaN(val) || !isfinite(val)) ? 0.0 : val;
    const long iClamp  = clean >= 4.5e18 ? 4_500_000_000_000_000_000L
                       : (clean <= -4.5e18 ? -4_500_000_000_000_000L : cast(long)clean);
    const bool valChanged = (sl.num_val != clean);
    shmBeginSlotWrite(sl);
    if (valChanged || sl.quality != qual) {
        shmVolatileStoreDouble(&sl.num_val, clean);
        shmVolatileStoreLong(&sl.int_val, iClamp);
        if (valChanged) {
            if (cast(double)iClamp == clean && iClamp >= -9_000_000_000_000_000L && iClamp <= 9_000_000_000_000_000L) {
                formatInt64ToFixedStrNogc(sl.str_val, iClamp);
            } else {
                snprintf(sl.str_val.ptr, sl.str_val.length, "%.6g", clean);
            }
        }
        volatileStore(&sl.quality, qual);
    }
    volatileStore(&sl.updated_ns, nowNs);
    shmEndSlotWrite(sl);
}

private void markSlotStalePreservingValNogc(MechShmLayout* shm, int idx, ulong nowNs) nothrow @nogc {
    if (shm is null || idx < 0) return;
    auto sl = &shm.globals[idx];
    shmBeginSlotWrite(sl);
    volatileStore(&sl.quality, GVL_QUALITY_STALE);
    volatileStore(&sl.updated_ns, nowNs);
    shmEndSlotWrite(sl);
}

private int clampDoubleToInt32Nogc(double v, int fallback) nothrow @nogc pure {
    if (isNaN(v) || !isfinite(v)) return fallback;
    if (v >= 2_147_483_647.0)  return int.max;
    if (v <= -2_147_483_648.0) return int.min;
    return cast(int)v;
}

private uint clampDoubleToPositiveU32Nogc(double v, uint fallback) nothrow @nogc pure {
    if (isNaN(v) || !isfinite(v) || v <= 0.0) return fallback;
    if (v >= 4_000_000_000.0) return 4_000_000_000U;
    return cast(uint)v;
}

/// True if `Mech-Studio` has entered `SIM_MODE_DRY_RUN` (`shm.header.sim_mode != 0`).
bool isStudioSimModeActiveNogc(const(MechShmLayout)* shm) nothrow @nogc {
    return shm !is null && atomicLoad!(MemoryOrder.acq)(shm.header.sim_mode) != 0U;
}

/// True if `Mech-Studio` is actively updating `shm.header.engine_heartbeat_ns` within `br.leaseTimeoutNs`.
bool isStudioHeartbeatActiveNogc(const(MechShmLayout)* shm, const ref ShmBusBridge br, ulong nowNs) nothrow @nogc {
    if (shm is null) return false;
    const ulong hb = volatileLoad(cast(ulong*)&shm.header.engine_heartbeat_ns);
    if (hb == 0UL) return false;
    return elapsedNsWrapSafe(nowNs, hb) <= br.leaseTimeoutNs;
}

/// True if `Mech-Studio` wrote a non-zero `engine_heartbeat_ns` and it expired past `br.leaseTimeoutNs`.
bool isStudioHeartbeatExpiredNogc(const(MechShmLayout)* shm, const ref ShmBusBridge br, ulong nowNs) nothrow @nogc {
    if (shm is null) return false;
    const ulong hb = volatileLoad(cast(ulong*)&shm.header.engine_heartbeat_ns);
    if (hb == 0UL) return false;
    return elapsedNsWrapSafe(nowNs, hb) > br.leaseTimeoutNs;
}

/// True ONLY when drive torque/output actuation is permitted:
/// requires mapped SHM, `sim_mode == 0`, active `engine_heartbeat_ns` lease, and (`SYSTEM.plc_ready` OR `manualLease` when `SYSTEM.plc_ready` exists).
bool isAxisActuationPermittedNogc(
    const(MechShmLayout)* shm,
    const ref ShmBusBridge br,
    bool axisManualLease,
    ulong nowNs
) nothrow @nogc {
    if (shm is null || isStudioSimModeActiveNogc(shm)) return false;
    if (!isStudioHeartbeatActiveNogc(shm, br, nowNs)) return false;
    if (br.sPlcReady >= 0) {
        const bool plcReady = shmReadSlotBool(&shm.globals[br.sPlcReady]) != 0;
        if (!plcReady && !axisManualLease) return false;
    }
    return true;
}

/// Actively clear command latches in SHM on fault / offline / deadman expiry so axes never auto-resume.
void disarmAxisCommandsInShmNogc(MechShmLayout* shm, const ref AxisSlotCache ax, ulong nowNs) nothrow @nogc {
    writeIntSlotFastNogc (shm, ax.sControlword, 0,     GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc(shm, ax.sEnable,      false, GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc(shm, ax.sJogFwd,      false, GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc(shm, ax.sJogRev,      false, GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc(shm, ax.sMoveAbs,     false, GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc(shm, ax.sHome,        false, GVL_QUALITY_GOOD, nowNs);
    writeIntSlotFastNogc (shm, ax.sDoutMask,    0,     GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc(shm, ax.sOut1Cmd,     false, GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc(shm, ax.sOut2Cmd,     false, GVL_QUALITY_GOOD, nowNs);
}

/// Snapshot all command slots for one axis via `@nogc nothrow` seqlock reads.
DriveCommandInput readAxisCommandSnapshotNogc(const(MechShmLayout)* shm, const ref AxisSlotCache ax) nothrow @nogc {
    DriveCommandInput c;
    if (shm is null) return c;

    c.manualLease = ax.sManualLease >= 0 && shmReadSlotBool(&shm.globals[ax.sManualLease]) != 0;
    const long cwRaw = ax.sControlword >= 0 ? shmReadSlotInt(&shm.globals[ax.sControlword]) : 0;
    c.enable     = ax.sEnable     >= 0 && shmReadSlotBool(&shm.globals[ax.sEnable]) != 0;
    c.faultReset = ax.sFaultReset >= 0 && shmReadSlotBool(&shm.globals[ax.sFaultReset]) != 0;
    c.quickStop  = ax.sQuickStop  >= 0 && shmReadSlotBool(&shm.globals[ax.sQuickStop]) != 0;
    c.jogFwd     = ax.sJogFwd     >= 0 && shmReadSlotBool(&shm.globals[ax.sJogFwd]) != 0;
    c.jogRev     = ax.sJogRev     >= 0 && shmReadSlotBool(&shm.globals[ax.sJogRev]) != 0;
    c.moveAbs    = ax.sMoveAbs    >= 0 && shmReadSlotBool(&shm.globals[ax.sMoveAbs]) != 0;
    c.home       = ax.sHome       >= 0 && shmReadSlotBool(&shm.globals[ax.sHome]) != 0;

    if (cwRaw > 0 && cwRaw <= 0xFFFFL && (c.manualLease || !c.enable)) {
        c.rawCwActive    = true;
        c.rawControlword = cast(ushort)cwRaw;
    }

    const long mVal = ax.sMode >= 0 ? shmReadSlotInt(&shm.globals[ax.sMode]) : CIA402_MODE_PV;
    c.mode       = (mVal >= -128 && mVal <= 127) ? cast(byte)mVal : CIA402_MODE_PV;
    c.targetPos  = ax.sTargetPos  >= 0 ? clampDoubleToInt32Nogc(shmReadSlotFloat(&shm.globals[ax.sTargetPos]), 0) : 0;
    c.targetVel  = ax.sTargetVel  >= 0 ? clampDoubleToInt32Nogc(shmReadSlotFloat(&shm.globals[ax.sTargetVel]), 0) : 0;
    c.jogVel     = ax.sJogVel     >= 0 ? clampDoubleToInt32Nogc(shmReadSlotFloat(&shm.globals[ax.sJogVel]), 2_000) : 2_000;
    c.profileVel = ax.sProfileVel >= 0 ? clampDoubleToPositiveU32Nogc(shmReadSlotFloat(&shm.globals[ax.sProfileVel]), 20_000U) : 20_000U;
    c.accel      = ax.sAccel      >= 0 ? clampDoubleToPositiveU32Nogc(shmReadSlotFloat(&shm.globals[ax.sAccel]), 100_000U)     : 100_000U;
    c.decel      = ax.sDecel      >= 0 ? clampDoubleToPositiveU32Nogc(shmReadSlotFloat(&shm.globals[ax.sDecel]), 100_000U)     : 100_000U;

    uint dout = ax.sDoutMask >= 0 ? cast(uint)(shmReadSlotInt(&shm.globals[ax.sDoutMask]) & 0xFFFF_FFFFL) : 0U;
    if (ax.sOut1Cmd >= 0 && shmReadSlotBool(&shm.globals[ax.sOut1Cmd]) != 0) dout |= 1U;
    if (ax.sOut2Cmd >= 0 && shmReadSlotBool(&shm.globals[ax.sOut2Cmd]) != 0) dout |= 2U;
    c.doutMask = dout;
    return c;
}

/// Write bus-level health telemetry (`Heartbeat`, `BusUp`, `SlaveCount` + `disarm_gen`, `Wkc*`, `CycleJitterUs`).
void writeBusHealthNogc(
    MechShmLayout* shm,
    const ref ShmBusBridge br,
    long cycleSeq,
    bool busOnline,
    uint onlineNodes,
    uint expectedWkc,
    uint actualWkc,
    double jitterUs,
    ulong nowNs
) nothrow @nogc {
    if (shm is null) return;
    if (isStudioSimModeActiveNogc(shm)) {
        writeFloatSlotFastNogc(shm, br.busSlots.sCycleJitterUs, jitterUs, GVL_QUALITY_GOOD, nowNs);
        if (br.usingDefaultAxisSlots) {
            writeFloatSlotFastNogc(shm, br.compatBusSlots.sCycleJitterUs, jitterUs, GVL_QUALITY_GOOD, nowNs);
        }
        return;
    }

    writeIntSlotFastNogc  (shm, br.busSlots.sHeartbeat,     cycleSeq,               GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, br.busSlots.sBusUp,         busOnline,              GVL_QUALITY_GOOD, nowNs);
    writeIntSlotFastNogc  (shm, br.busSlots.sSlaveCount,    cast(long)onlineNodes,  GVL_QUALITY_GOOD, nowNs);
    if (br.busSlots.sSlaveCount >= 0) {
        // Safety invariant: always publish disarmGen even if slot.forced != 0
        shmWriteSlotAuxU32(&shm.globals[br.busSlots.sSlaveCount], br.disarmGen);
        volatileStore(&shm.globals[br.busSlots.sSlaveCount].updated_ns, nowNs);
    }
    writeIntSlotFastNogc  (shm, br.busSlots.sWkcExpected,   cast(long)expectedWkc,  GVL_QUALITY_GOOD, nowNs);
    writeIntSlotFastNogc  (shm, br.busSlots.sWkcActual,     cast(long)actualWkc,    GVL_QUALITY_GOOD, nowNs);
    writeFloatSlotFastNogc(shm, br.busSlots.sCycleJitterUs, jitterUs,               GVL_QUALITY_GOOD, nowNs);

    if (br.usingDefaultAxisSlots) {
        writeIntSlotFastNogc  (shm, br.compatBusSlots.sHeartbeat,     cycleSeq,               GVL_QUALITY_GOOD, nowNs);
        writeBoolSlotFastNogc (shm, br.compatBusSlots.sBusUp,         busOnline,              GVL_QUALITY_GOOD, nowNs);
        writeIntSlotFastNogc  (shm, br.compatBusSlots.sSlaveCount,    cast(long)onlineNodes,  GVL_QUALITY_GOOD, nowNs);
        if (br.compatBusSlots.sSlaveCount >= 0) {
            shmWriteSlotAuxU32(&shm.globals[br.compatBusSlots.sSlaveCount], br.disarmGen);
            volatileStore(&shm.globals[br.compatBusSlots.sSlaveCount].updated_ns, nowNs);
        }
        writeIntSlotFastNogc  (shm, br.compatBusSlots.sWkcExpected,   cast(long)expectedWkc,  GVL_QUALITY_GOOD, nowNs);
        writeIntSlotFastNogc  (shm, br.compatBusSlots.sWkcActual,     cast(long)actualWkc,    GVL_QUALITY_GOOD, nowNs);
        writeFloatSlotFastNogc(shm, br.compatBusSlots.sCycleJitterUs, jitterUs,               GVL_QUALITY_GOOD, nowNs);
    }
}

/// Write per-axis feedback (`Statusword`, `ActualPos`, `ActualTorque`, `ErrorCode`, `DigitalInputs`, `BusOnline`, etc.).
void writeAxisFeedbackNogc(
    MechShmLayout* shm,
    const ref ShmBusBridge br,
    uint axisIdx,
    bool nodeOnline,
    const ref Cia402WireIn fb,
    uint doutEcho,
    ushort transportFaultOverride,
    ulong nowNs
) nothrow @nogc {
    if (shm is null || axisIdx >= br.axisCount) return;
    if (isStudioSimModeActiveNogc(shm)) return;

    const auto ax = &br.axes[axisIdx];
    const uint bGen = br.bootGen[axisIdx];

    if (!nodeOnline) {
        const ushort latchedErr = transportFaultOverride != 0 ? transportFaultOverride : fb.errorCode;
        writeBoolSlotFastNogc(shm, ax.sBusOnline,     false, GVL_QUALITY_GOOD,  nowNs);
        writeBoolSlotFastNogc(shm, ax.sFault,         true,  GVL_QUALITY_GOOD,  nowNs);
        writeIntSlotFastNogc (shm, ax.sErrorCode,     cast(long)latchedErr, GVL_QUALITY_GOOD, nowNs);
        writeBoolSlotFastNogc(shm, ax.sReady,         false, GVL_QUALITY_STALE, nowNs);
        if (ax.sReady >= 0) {
            shmWriteSlotAuxU32(&shm.globals[ax.sReady], bGen);
            volatileStore(&shm.globals[ax.sReady].updated_ns, nowNs);
        }
        writeBoolSlotFastNogc(shm, ax.sEnabled,       false, GVL_QUALITY_STALE, nowNs);
        writeBoolSlotFastNogc(shm, ax.sTargetReached, false, GVL_QUALITY_STALE, nowNs);
        writeBoolSlotFastNogc(shm, ax.sOut1,          false, GVL_QUALITY_STALE, nowNs);
        writeBoolSlotFastNogc(shm, ax.sOut2,          false, GVL_QUALITY_STALE, nowNs);

        markSlotStalePreservingValNogc(shm, ax.sStatusword,    nowNs);
        markSlotStalePreservingValNogc(shm, ax.sActualPos,     nowNs);
        markSlotStalePreservingValNogc(shm, ax.sActualVel,     nowNs);
        markSlotStalePreservingValNogc(shm, ax.sActualTorque,  nowNs);
        markSlotStalePreservingValNogc(shm, ax.sDinMask,       nowNs);
        markSlotStalePreservingValNogc(shm, ax.sDigitalInputs, nowNs);
        markSlotStalePreservingValNogc(shm, ax.sIn3,           nowNs);
        markSlotStalePreservingValNogc(shm, ax.sIn4,           nowNs);
        markSlotStalePreservingValNogc(shm, ax.sIn5,           nowNs);
        markSlotStalePreservingValNogc(shm, ax.sIn6,           nowNs);
        disarmAxisCommandsInShmNogc(shm, *ax, nowNs);
        return;
    }

    const ushort sw      = fb.statusword;
    const ushort swStd   = cast(ushort)(sw & CIA402_SW_MASK_STD);
    const bool   isReady = (swStd == CIA402_SW_READY_TO_SWITCH_ON) ||
                           (swStd == CIA402_SW_SWITCHED_ON)        ||
                           (swStd == CIA402_SW_OPERATION_ENABLED);
    const bool   isEn    = (swStd == CIA402_SW_OPERATION_ENABLED) && ((sw & 0x004F) != 0x000F);
    const ushort errEff  = transportFaultOverride != 0 ? transportFaultOverride : fb.errorCode;
    const bool   isFlt   = ((sw & CIA402_SW_BIT_FAULT) != 0) || (errEff != 0);
    const bool   tgtRch  = ((sw & CIA402_SW_BIT_TARGET_REACHED) != 0);
    const uint   normDin = ((fb.digitalInputs >> 16) & 0x3FU) | (fb.digitalInputs & 0x3FU);

    writeBoolSlotFastNogc (shm, ax.sBusOnline,     true,                        GVL_QUALITY_GOOD, nowNs);
    writeIntSlotFastNogc  (shm, ax.sStatusword,    cast(long)sw,                GVL_QUALITY_GOOD, nowNs);
    if (ax.sStatusword >= 0) {
        shmWriteSlotAuxU32(&shm.globals[ax.sStatusword], cast(uint)(cast(ubyte)fb.modeDisp));
    }
    writeBoolSlotFastNogc (shm, ax.sReady,         isReady,                     GVL_QUALITY_GOOD, nowNs);
    if (ax.sReady >= 0) {
        shmWriteSlotAuxU32(&shm.globals[ax.sReady], bGen);
        volatileStore(&shm.globals[ax.sReady].updated_ns, nowNs);
    }
    writeBoolSlotFastNogc (shm, ax.sEnabled,       isEn,                        GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, ax.sFault,         isFlt,                       GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, ax.sTargetReached, tgtRch,                      GVL_QUALITY_GOOD, nowNs);
    writeIntSlotFastNogc  (shm, ax.sErrorCode,     cast(long)errEff,            GVL_QUALITY_GOOD, nowNs);
    writeFloatSlotFastNogc(shm, ax.sActualPos,     cast(double)fb.actualPos,    GVL_QUALITY_GOOD, nowNs);
    writeFloatSlotFastNogc(shm, ax.sActualVel,     cast(double)fb.actualVel,    GVL_QUALITY_GOOD, nowNs);
    writeFloatSlotFastNogc(shm, ax.sActualTorque,  cast(double)fb.actualTorque, GVL_QUALITY_GOOD, nowNs);
    writeIntSlotFastNogc  (shm, ax.sDinMask,       cast(long)normDin,           GVL_QUALITY_GOOD, nowNs);
    if (ax.sDinMask >= 0) {
        shmWriteSlotAuxU32(&shm.globals[ax.sDinMask], fb.digitalInputs);
    }
    writeIntSlotFastNogc  (shm, ax.sDigitalInputs, cast(long)fb.digitalInputs,  GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, ax.sIn3,           (normDin & (1U << 2)) != 0,  GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, ax.sIn4,           (normDin & (1U << 3)) != 0,  GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, ax.sIn5,           (normDin & (1U << 4)) != 0,  GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, ax.sIn6,           (normDin & (1U << 5)) != 0,  GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, ax.sOut1,          (doutEcho & 1U) != 0,        GVL_QUALITY_GOOD, nowNs);
    writeBoolSlotFastNogc (shm, ax.sOut2,          (doutEcho & 2U) != 0,        GVL_QUALITY_GOOD, nowNs);
}

static assert(__traits(compiles, () nothrow @nogc {
    ShmBusBridge br;
    br.configure("EPL", 4, 250);
    Cia402WireIn fb;
    ensureBusSlotsBoundNogc(null, br, 100UL);
    auto cmd = readAxisCommandSnapshotNogc(null, br.axes[0]);
    cast(void)cmd;
    writeBusHealthNogc(null, br, 1L, true, 4U, 4U, 4U, 1.2, 100UL);
    writeAxisFeedbackNogc(null, br, 0U, true, fb, 0U, 0, 100UL);
    g_motion_diag_ring.enqueueNogc(DIAG_SEV_WARN, 0xFF38, "EPL", 2, "CN Pres timeout");
}));
