module config.motion_conf;

import std.conv : to;
import std.file : exists, readText;
import std.process : environment;
import std.string : strip, splitLines, indexOf, toLower, toUpper, split;

import mech.abi.shm : DEFAULT_MECH_GVL_PATH;
import mech.abi.motion : MOTION_MAX_AXES;
import transports.serial : SerialWireProfile, BALDOR_PRESET_FMH2A_BAUD, BALDOR_PRESET_MINT_BAUD;

enum MotionTransportKind : ubyte {
    None      = 0,
    Ethercat  = 1,
    Powerlink = 2,
    Serial    = 3
}

enum size_t MAX_CONFIGURED_BUSES = 8;

struct MotionBusConfig {
    bool                enabled          = true;
    MotionTransportKind transport        = MotionTransportKind.None;
    string              busId            = "ECAT";
    string              ifaceOrPort      = "none"; // e.g. enp8s0, enp3s0, /dev/ttyS0, /dev/ttyUSB0, none
    uint                cycleUs          = 1_000;
    uint                presTimeoutUs    = 35;     // EPL sequential hub PRes timeout
    uint                rxTimeoutUs      = 120;    // EtherCAT LRW timeout
    uint                maxMissedFrames  = 3;      // 0xFF37 / 0xFF38 / 0xFF39 latch threshold
    ubyte[]             nodeIds          = [1];    // CN IDs (1..239) or serial slave IDs

    // Serial-specific parameters
    SerialWireProfile   serialProfile    = SerialWireProfile.BaldorHcp;
    uint                baudRate         = BALDOR_PRESET_FMH2A_BAUD;
    uint                pollHz           = 100;    // 50..250 Hz decoupled cadence
    uint                replyTimeoutUs   = 3_500;
    bool                hwFlowCrtscts    = false;
    bool                modbusBigEndian  = true;   // Baldor/ABB default
}

struct MotionDaemonConfig {
    string            shmPath      = DEFAULT_MECH_GVL_PATH;
    uint              shmLeaseMs   = 250;
    string            lockPath     = "/run/mech/motion.lock";
    string            manifestPath = "/run/mech/hardware.d/motion.json";
    string            discoveryPath= "/run/mech/motion_discovery.json";
    MotionBusConfig[] buses;
}

private bool parseBoolVal(string v, bool defVal = false) {
    string s = v.strip().toLower();
    if (s == "1" || s == "true" || s == "yes" || s == "on")  return true;
    if (s == "0" || s == "false" || s == "no" || s == "off") return false;
    return defVal;
}

private uint parseUintVal(string v, uint defVal) {
    try {
        return v.strip().to!uint;
    } catch (Exception) {
        return defVal;
    }
}

private ubyte[] parseNodeList(string raw) {
    ubyte[] outIds;
    foreach (part; raw.split(",")) {
        string t = part.strip();
        if (t.length == 0) continue;
        try {
            uint n = t.to!uint;
            if (n >= 1 && n <= 239 && outIds.length < MOTION_MAX_AXES) {
                outIds ~= cast(ubyte)n;
            }
        } catch (Exception) {}
    }
    return outIds.length > 0 ? outIds : [cast(ubyte)1];
}

private string stripQuotes(string raw) {
    string s = raw.strip();
    if (s.length >= 2 && ((s[0] == '"' && s[$ - 1] == '"') || (s[0] == '\'' && s[$ - 1] == '\''))) {
        return s[1 .. $ - 1];
    }
    return s;
}

private MotionTransportKind parseTransportKind(string raw) {
    string s = raw.strip().toLower();
    if (s == "ethercat" || s == "ecat" || s == "0x88a4")           return MotionTransportKind.Ethercat;
    if (s == "powerlink" || s == "epl" || s == "0x88ab")           return MotionTransportKind.Powerlink;
    if (s == "serial" || s == "rs232" || s == "rs485" || s == "tty") return MotionTransportKind.Serial;
    return MotionTransportKind.None;
}

private SerialWireProfile parseSerialProfile(string raw, ref uint ioBaud) {
    string s = raw.strip().toLower();
    if (s == "baldor_hcp_19200" || s == "mintdrive_hcp") {
        ioBaud = BALDOR_PRESET_MINT_BAUD;
        return SerialWireProfile.BaldorHcp;
    }
    if (s == "baldor_hcp" || s == "baldor_hcp_57600" || s == "hcp" || s == "hcp2") {
        return SerialWireProfile.BaldorHcp;
    }
    if (s == "modbus_rtu" || s == "modbus") {
        return SerialWireProfile.ModbusRtu;
    }
    if (s == "ascii_line" || s == "ascii") {
        return SerialWireProfile.AsciiLine;
    }
    return SerialWireProfile.BaldorHcp;
}

/// Parse declarative `/etc/mech/motion.conf` text supporting simultaneous multi-bus `[bus.<ID>]` sections.
MotionDaemonConfig parseMotionConfigText(string text) {
    MotionDaemonConfig cfg;
    string currentSection = "";
    ptrdiff_t curBusIdx = -1;

    foreach (rawLine; text.splitLines()) {
        string line = rawLine.strip();
        if (line.length == 0 || line[0] == '#' || line[0] == ';') continue;

        // Strip inline `#` comment outside quotes
        bool inQuotes = false;
        for (size_t i = 0; i < line.length; ++i) {
            if (line[i] == '"' || line[i] == '\'') inQuotes = !inQuotes;
            else if (!inQuotes && line[i] == '#') {
                line = line[0 .. i].strip();
                break;
            }
        }
        if (line.length == 0) continue;

        if (line[0] == '[' && line[$ - 1] == ']') {
            currentSection = line[1 .. $ - 1].strip();
            string lowSec = currentSection.toLower();
            if (lowSec.length > 4 && lowSec[0 .. 4] == "bus.") {
                string rawBusId = currentSection[4 .. $].strip().toUpper();
                if (cfg.buses.length < MAX_CONFIGURED_BUSES) {
                    MotionBusConfig b;
                    b.busId = rawBusId.length > 0 ? rawBusId : "BUS0";
                    cfg.buses ~= b;
                    curBusIdx = cast(ptrdiff_t)cfg.buses.length - 1;
                } else {
                    curBusIdx = -1;
                }
            } else {
                curBusIdx = -1;
            }
            continue;
        }

        const auto eq = line.indexOf('=');
        if (eq <= 0) continue;
        string key = line[0 .. eq].strip().toLower();
        string val = stripQuotes(line[eq + 1 .. $]);

        if (curBusIdx < 0) {
            if (key == "shm_path" || key == "mech_shm_path") {
                if (val.length > 0) cfg.shmPath = val;
            } else if (key == "shm_lease_ms" || key == "mech_motion_lease_ms") {
                cfg.shmLeaseMs = parseUintVal(val, 250);
            } else if (key == "lock_path") {
                if (val.length > 0) cfg.lockPath = val;
            } else if (key == "hw_manifest" || key == "manifest_path") {
                if (val.length > 0) cfg.manifestPath = val;
            } else if (key == "discovery_json" || key == "discovery_path") {
                if (val.length > 0) cfg.discoveryPath = val;
            }
        } else {
            auto b = &cfg.buses[curBusIdx];
            switch (key) {
                case "enabled":
                    b.enabled = parseBoolVal(val, true);
                    break;
                case "transport":
                case "protocol":
                    b.transport = parseTransportKind(val);
                    break;
                case "bus_id":
                    if (val.length > 0) b.busId = val.toUpper();
                    break;
                case "iface":
                case "interface":
                case "port":
                case "device":
                    b.ifaceOrPort = val;
                    break;
                case "cycle_us":
                    b.cycleUs = parseUintVal(val, 1_000);
                    break;
                case "pres_timeout_us":
                    b.presTimeoutUs = parseUintVal(val, 35);
                    break;
                case "rx_timeout_us":
                case "wkc_timeout_us":
                    b.rxTimeoutUs = parseUintVal(val, 120);
                    break;
                case "max_missed_pres":
                case "max_missed_wkc":
                case "max_missed_replies":
                case "max_missed":
                    b.maxMissedFrames = parseUintVal(val, 3);
                    break;
                case "nodes":
                case "node_ids":
                case "cn_nodes":
                case "slave_ids":
                    b.nodeIds = parseNodeList(val);
                    break;
                case "wire_profile":
                case "profile":
                    b.serialProfile = parseSerialProfile(val, b.baudRate);
                    break;
                case "baud":
                case "baud_rate":
                    b.baudRate = parseUintVal(val, BALDOR_PRESET_FMH2A_BAUD);
                    break;
                case "poll_hz":
                    b.pollHz = parseUintVal(val, 100);
                    break;
                case "reply_timeout_us":
                    b.replyTimeoutUs = parseUintVal(val, 3_500);
                    break;
                case "crtscts":
                case "hw_flow":
                    b.hwFlowCrtscts = parseBoolVal(val, false);
                    break;
                case "endian":
                case "word_order":
                    b.modbusBigEndian = (val.toLower() != "little" && val.toLower() != "le");
                    break;
                case "modbus_big_endian":
                    b.modbusBigEndian = parseBoolVal(val, true);
                    break;
                default:
                    break;
            }
        }
    }
    return cfg;
}

/// Load `/etc/mech/motion.conf` (if present) and apply environment overrides.
MotionDaemonConfig loadMotionDaemonConfig(string confPath = "/etc/mech/motion.conf") {
    MotionDaemonConfig cfg;
    if (confPath.length > 0 && exists(confPath)) {
        cfg = parseMotionConfigText(readText(confPath));
    }
    auto envShm = environment.get("MECH_SHM_PATH", "");
    if (envShm.length > 0) cfg.shmPath = envShm;
    auto envLease = environment.get("MECH_MOTION_SHM_LEASE_MS", "");
    if (envLease.length > 0) cfg.shmLeaseMs = parseUintVal(envLease, cfg.shmLeaseMs);
    return cfg;
}
