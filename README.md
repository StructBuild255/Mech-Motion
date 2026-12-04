# Mech-Motion (`v0.1.1`)

**Unified Pure-Dlang Real-Time Servo & Drive Protocol Sidecar (`mech-motiond` / `Mech-ABI v0.5.4`)**

`Mech-Motion` (`mech-motiond`) is the standalone real-time drive-protocol sidecar for the Mech Stack. It bridges dedicated industrial Ethernet and serial servo drives directly into `/dev/shm/mech_gvl` (`MOTION.*` slots) using `O(1)` pre-resolved slot indices and seqlocks while keeping `Mech-Studio` hardware-agnostic (free of `CAP_NET_RAW`) and leaving `SocketCAN` + discrete I/O exclusively to `Mech-Driver` (`mech-driverd`).

---

## Supported Drive Transports

1. **`ethercat` (`0x88A4` Industrial Ethernet Master)**
   - Pure-Dlang `@nogc nothrow` logical `LRW` process-data engine (`28 B` RxPDO / `20 B` TxPDO per CiA DS-402 axis), working-counter (`WKC`) glitch ride-through, and deterministic `0xFF37` (`FAULT_ECAT_WKC_TIMEOUT`) watchdog latching.
2. **`powerlink` (`0x88AB` Ethernet POWERLINK Managing Node, EPSG DS 301, Node `240` / `0xF0`)**
   - Engineered specifically for daisy-chained **Baldor / ABB MicroFlex e100** `CiA DS-402` drives whose `E1`/`E2` ports use an internal `500 ns` repeating hub.
   - **Sequential Hub Collision Discipline:** Transmits multicast `SoC` (`0x01`), polls each active Controlled Node (`1..239`) strictly sequentially (`PReq[i]` -> bounded non-blocking RX up to `pres_timeout_us` default `35 us` for `PRes[i]` before issuing `PReq[i+1]`), and concludes with multicast `SoA` (`0x05`) + round-robin `ASnd` (`0x06`) invites (`IdentRequest`, `StatusRequest`, `NMTCommandService`, and expedited SDO `0x1006` configuration).
   - Asynchronous per-CN NMT boot walk (`NOT_ACTIVE -> PRE_OP_1 -> PRE_OP_2 -> READY_TO_OPERATE -> OPERATIONAL`) never stalls already-operational axes; `max_missed_pres` (default `3`) drops `BusOnline = false` and latches fault `0xFF38` (`FAULT_EPL_PRES_TIMEOUT`).
   - Supports Linux `AF_PACKET` (`SOCK_RAW`, EPSG DS 301 multicast memberships `01-11-1E-00-00-01` through `01-11-1E-00-00-04`) and unprivileged `socketpair` loopback for rootless verification.
3. **`serial` (Decoupled `50–250 Hz` Non-Blocking POSIX `termios` RS-232 / RS-485 Worker)**
   - Runs on an isolated `@nogc nothrow` worker thread (`9600..115200` baud, `57600` / `19200` Baldor presets, optional `CRTSCTS` hardware handshaking, and POSIX PTY loopback) so UART turnaround never delays `1 kHz` `ethercat` or `powerlink` cycles:
     - `baldor_hcp`: Baldor Host Comms Protocol (`HCP`/`HCP2`) XOR-checksummed ASCII frames for surplus Baldor MicroFlex `FMH2A`, Flex+Drive II, and MintDrive II drives.
     - `modbus_rtu`: Binary `CRC-16` master (`FC 0x03`, `0x06`, `0x10`) with configurable **big-endian word/byte order** (Baldor/ABB default) and little-endian support.
     - `ascii_line`: Fixed-buffer `\r` / `\r\n` command/response state machine for generic RS-232 servo indexers.
   - After `max_missed_replies` (default `3`), drops `BusUp = false` and latches fault `0xFF39` (`FAULT_SERIAL_DRIVE_TIMEOUT`).

---

## Standalone Build & Verification (No Root Required)

`Mech-Motion` vendors `Mech-ABI v0.5.4` under `vendor/mech_abi/` and compiles cleanly on Intel Atom Goldmont SSE4.2 (`-mcpu=goldmont -mattr=-avx,-avx2,-fma,-bmi,-bmi2,-lzcnt`) with zero Python and zero C wrappers:

```bash
git clone https://github.com/StructBuild255/Mech-Motion.git
cd Mech-Motion
./build.sh
./mech-motiond --selftest
./scripts/build_deb.sh
```

---

## License

Licensed under the **GNU General Public License v3.0 (`GPL-3.0`)** (`vendor/mech_abi` is MIT-licensed). See `LICENSE` and `NOTICE`.
