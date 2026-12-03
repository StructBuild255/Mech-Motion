module core.cia402;

import core.math : fabs;
import mech.abi.motion;

enum ushort FAULT_ECAT_WKC_TIMEOUT     = 0xFF37;
enum ushort FAULT_EPL_PRES_TIMEOUT     = 0xFF38;
enum ushort FAULT_SERIAL_DRIVE_TIMEOUT = 0xFF39;
enum ushort FAULT_PP_HANDSHAKE_TIMEOUT = 0xFF11;
enum ushort FAULT_HM_HANDSHAKE_TIMEOUT = 0xFF12;

/// Normalized command inputs read from `/dev/shm/mech_gvl` for one drive axis.
struct DriveCommandInput {
    bool   manualLease     = false;
    bool   rawCwActive     = false;
    ushort rawControlword  = 0;
    bool   enable          = false;
    bool   faultReset      = false;
    bool   quickStop       = false;
    bool   jogFwd          = false;
    bool   jogRev          = false;
    bool   moveAbs         = false;
    bool   home            = false;
    byte   mode            = CIA402_MODE_PV;
    int    targetPos       = 0;
    int    targetVel       = 0;
    int    jogVel          = 2_000;
    uint   profileVel      = 20_000;
    uint   accel           = 100_000;
    uint   decel           = 100_000;
    uint   doutMask        = 0;
}

/// Outbound process data synthesized by the CiA 402 sequencer for wire transmission.
struct Cia402WireOut {
    ushort controlword = 0;
    byte   modeOfOp    = CIA402_MODE_PV;
    int    targetPos   = 0;
    int    targetVel   = 0;
    uint   profileVel  = 20_000;
    uint   accel       = 100_000;
    uint   decel       = 100_000;
    uint   digitalOut  = 0;
}

/// Inbound process data decoded from a physical or simulated drive.
struct Cia402WireIn {
    ushort statusword    = 0;
    ushort errorCode     = 0;
    int    actualPos     = 0;
    int    actualVel     = 0;
    short  actualTorque  = 0;
    byte   modeDisp      = CIA402_MODE_PV;
    uint   digitalInputs = 0;
}

/// Per-axis `@nogc nothrow` CiA DS-402 state sequencer.
struct Cia402Sequencer {
    bool prevFaultReset       = false;
    bool prevMoveAbs          = false;
    bool prevHome             = false;
    uint faultResetHoldScans  = 0;
    bool postResetZeroScan    = false;
    uint switchedOnDwellScans = 0;
    bool reseedTargetNeeded   = true;
    int  latchedPpTarget      = 0;
    bool ppSetPointAsserted   = false;
    uint ppAckWaitScans       = 0;
    bool hmActive             = false;
    double cspCmdPos          = 0.0;
    ushort handshakeFaultCode = 0;

    void resetOnBusLoss() nothrow @nogc pure {
        faultResetHoldScans  = 0;
        postResetZeroScan    = false;
        switchedOnDwellScans = 0;
        reseedTargetNeeded   = true;
        ppSetPointAsserted   = false;
        ppAckWaitScans       = 0;
        hmActive             = false;
    }

    Cia402WireOut step(const ref DriveCommandInput cmd, const ref Cia402WireIn fb, double dtSec = 0.001) nothrow @nogc pure {
        Cia402WireOut o;
        o.profileVel = cmd.profileVel > 0 ? cmd.profileVel : 20_000U;
        o.accel      = cmd.accel      > 0 ? cmd.accel      : 100_000U;
        o.decel      = cmd.decel      > 0 ? cmd.decel      : 100_000U;
        o.digitalOut = cmd.doutMask;

        const bool riseFaultReset = cmd.faultReset && !prevFaultReset;
        const bool riseMoveAbs    = cmd.moveAbs    && !prevMoveAbs;
        const bool riseHome       = cmd.home       && !prevHome;
        prevFaultReset = cmd.faultReset;
        prevMoveAbs    = cmd.moveAbs;
        prevHome       = cmd.home;

        if (riseFaultReset) {
            handshakeFaultCode = 0;
            if ((fb.statusword & CIA402_SW_BIT_FAULT) != 0) {
                faultResetHoldScans = 8U;
            }
        }

        // Direct raw Controlword pass-through when explicitly driven
        if (cmd.rawCwActive) {
            o.controlword = cmd.rawControlword;
            o.modeOfOp    = cmd.mode != CIA402_MODE_NONE ? cmd.mode : CIA402_MODE_PP;
            o.targetPos   = cmd.targetPos;
            o.targetVel   = cmd.targetVel;
            return o;
        }

        const ushort sw = fb.statusword;
        const bool faultReactionActive = ((sw & 0x004F) == 0x000F);
        const bool faultLatched        = ((sw & CIA402_SW_BIT_FAULT) != 0);

        // Determine active mode of operation
        byte desiredMode = cmd.mode;
        if (desiredMode != CIA402_MODE_PP &&
            desiredMode != CIA402_MODE_PV &&
            desiredMode != CIA402_MODE_HM &&
            desiredMode != CIA402_MODE_CSP) {
            desiredMode = (cmd.jogFwd || cmd.jogRev) ? CIA402_MODE_PV : CIA402_MODE_PP;
        }
        if (riseHome || hmActive) {
            desiredMode = CIA402_MODE_HM;
        }
        o.modeOfOp = desiredMode;

        // Fault Reaction Active: hold Shutdown (0x0006) until drive latches Fault (0x0008)
        if (faultReactionActive) {
            o.controlword      = CIA402_CW_SHUTDOWN;
            o.targetPos        = fb.actualPos;
            o.targetVel        = 0;
            reseedTargetNeeded = true;
            return o;
        }

        // Fault Reset pulse train (0x0080 followed by 1 scan of 0x0000)
        if (faultResetHoldScans > 0U) {
            faultResetHoldScans--;
            if (faultResetHoldScans == 0U) postResetZeroScan = true;
            o.controlword      = CIA402_CW_FAULT_RESET;
            o.targetPos        = fb.actualPos;
            o.targetVel        = 0;
            reseedTargetNeeded = true;
            return o;
        }
        if (postResetZeroScan) {
            postResetZeroScan  = false;
            o.controlword      = CIA402_CW_DISABLE_VOLTAGE;
            o.targetPos        = fb.actualPos;
            o.targetVel        = 0;
            reseedTargetNeeded = true;
            return o;
        }

        if (faultLatched) {
            switchedOnDwellScans = 0;
            ppSetPointAsserted   = false;
            hmActive             = false;
            reseedTargetNeeded   = true;
            o.controlword        = CIA402_CW_DISABLE_VOLTAGE;
            o.targetPos          = fb.actualPos;
            o.targetVel          = 0;
            return o;
        }

        if (cmd.quickStop) {
            switchedOnDwellScans = 0;
            ppSetPointAsserted   = false;
            hmActive             = false;
            reseedTargetNeeded   = true;
            o.controlword        = CIA402_CW_QUICK_STOP;
            o.targetPos          = fb.actualPos;
            o.targetVel          = 0;
            return o;
        }

        if (!cmd.enable) {
            switchedOnDwellScans = 0;
            ppSetPointAsserted   = false;
            hmActive             = false;
            reseedTargetNeeded   = true;
            o.controlword        = CIA402_CW_SHUTDOWN;
            o.targetPos          = fb.actualPos;
            o.targetVel          = 0;
            return o;
        }

        // Staged CiA 402 power-up walk: 0x0040 -> 0x0021 (0x0006) -> 0x0023 (0x0007) -> 0x0027 (0x000F)
        const ushort swStd = cast(ushort)(sw & CIA402_SW_MASK_STD);
        const ushort swNr  = cast(ushort)(sw & CIA402_SW_MASK_NOT_READY);

        if (swNr == CIA402_SW_SWITCH_ON_DISABLED || swStd == 0x0000) {
            switchedOnDwellScans = 0;
            o.controlword        = CIA402_CW_SHUTDOWN;
            o.targetPos          = fb.actualPos;
            cspCmdPos            = cast(double)fb.actualPos;
            latchedPpTarget      = fb.actualPos;
            return o;
        }

        if (swStd == CIA402_SW_READY_TO_SWITCH_ON) {
            switchedOnDwellScans = 0;
            o.controlword        = CIA402_CW_SWITCH_ON;
            o.targetPos          = fb.actualPos;
            cspCmdPos            = cast(double)fb.actualPos;
            latchedPpTarget      = fb.actualPos;
            return o;
        }

        if (swStd == CIA402_SW_SWITCHED_ON) {
            switchedOnDwellScans++;
            o.targetPos     = fb.actualPos;
            cspCmdPos       = cast(double)fb.actualPos;
            latchedPpTarget = fb.actualPos;
            o.controlword   = (switchedOnDwellScans >= 2U)
                ? CIA402_CW_ENABLE_OPERATION
                : CIA402_CW_SWITCH_ON;
            return o;
        }

        if (swStd != CIA402_SW_OPERATION_ENABLED) {
            o.controlword = CIA402_CW_SHUTDOWN;
            o.targetPos   = fb.actualPos;
            return o;
        }

        // Operation Enabled (0x0027)
        if (reseedTargetNeeded) {
            reseedTargetNeeded = false;
            cspCmdPos          = cast(double)fb.actualPos;
            latchedPpTarget    = fb.actualPos;
            ppSetPointAsserted = false;
            ppAckWaitScans     = 0;
        }

        ushort cw = CIA402_CW_ENABLE_OPERATION;
        if (desiredMode == CIA402_MODE_PV) {
            int v = cmd.targetVel;
            if (cmd.jogFwd && !cmd.jogRev)      v =  (cmd.jogVel > 0 ? cmd.jogVel : 2_000);
            else if (cmd.jogRev && !cmd.jogFwd) v = -(cmd.jogVel > 0 ? cmd.jogVel : 2_000);
            o.targetVel = v;
            o.targetPos = fb.actualPos;
            ppSetPointAsserted = false;
        } else if (desiredMode == CIA402_MODE_HM) {
            if (riseHome) hmActive = true;
            if (hmActive) {
                const bool homedDone = ((sw & 0x1400) == 0x1400) && ((sw & 0x2000) == 0);
                if (homedDone) {
                    hmActive        = false;
                    latchedPpTarget = fb.actualPos;
                    cspCmdPos       = cast(double)fb.actualPos;
                } else {
                    cw |= CIA402_CW_BIT_NEW_SETPOINT; // 0x001F Homing Operation Start
                }
            }
            o.targetPos = fb.actualPos;
            o.targetVel = 0;
        } else if (desiredMode == CIA402_MODE_CSP) {
            const double err = cast(double)cmd.targetPos - cspCmdPos;
            const double maxStep = cast(double)o.profileVel * (dtSec > 0.0 ? dtSec : 0.001);
            if (fabs(err) <= maxStep) {
                cspCmdPos = cast(double)cmd.targetPos;
            } else {
                cspCmdPos += (err > 0.0 ? maxStep : -maxStep);
            }
            o.targetPos = cast(int)cspCmdPos;
            o.targetVel = 0;
        } else {
            // Profile Position (CIA402_MODE_PP == 1): supports both MoveAbs rising edge AND declarative PositionChase
            o.targetPos = cmd.targetPos;
            o.targetVel = 0;
            const bool ackHigh = ((sw & CIA402_SW_BIT_SETPOINT_ACK) != 0);
            const bool targetChanged = (cmd.targetPos != latchedPpTarget) || riseMoveAbs;

            if (ppSetPointAsserted) {
                if (ackHigh) {
                    // Drive latched setpoint; drop bit 4 so next mid-flight target change gets a clean rising edge
                    ppSetPointAsserted = false;
                    ppAckWaitScans     = 0;
                } else {
                    cw |= cast(ushort)(CIA402_CW_BIT_NEW_SETPOINT | CIA402_CW_BIT_CHANGE_IMMED);
                    ppAckWaitScans++;
                    if (ppAckWaitScans > 500U) {
                        handshakeFaultCode = FAULT_PP_HANDSHAKE_TIMEOUT;
                        ppSetPointAsserted = false;
                    }
                }
            } else if (targetChanged && !ackHigh) {
                latchedPpTarget    = cmd.targetPos;
                ppSetPointAsserted = true;
                ppAckWaitScans     = 0;
                cw |= cast(ushort)(CIA402_CW_BIT_NEW_SETPOINT | CIA402_CW_BIT_CHANGE_IMMED);
            }
        }

        o.controlword = cw;
        return o;
    }
}

/// Deterministic `@nogc nothrow` simulated CiA 402 servo plant for rootless co-sim selftests.
struct SimCia402DrivePlant {
    ushort statusword    = CIA402_SW_SWITCH_ON_DISABLED;
    ushort errorCode     = 0;
    int    actualPos     = 0;
    int    actualVel     = 0;
    short  actualTorque  = 0;
    byte   modeDisp      = CIA402_MODE_PP;
    uint   digitalInputs = 0;
    int    activeGoalPos = 0;
    bool   faultInjected = false;
    ushort injectedErr   = 0;

    void injectFault(ushort errCode) nothrow @nogc pure {
        faultInjected = true;
        injectedErr   = errCode != 0 ? errCode : 0x3210;
        errorCode     = injectedErr;
        statusword    = cast(ushort)(CIA402_SW_SWITCH_ON_DISABLED | CIA402_SW_BIT_FAULT);
        actualVel     = 0;
        actualTorque  = 0;
    }

    Cia402WireIn step(const ref Cia402WireOut rx, double dtSec = 0.001) nothrow @nogc pure {
        if (rx.modeOfOp != 0) modeDisp = rx.modeOfOp;

        if (faultInjected || (statusword & CIA402_SW_BIT_FAULT) != 0) {
            if ((rx.controlword & CIA402_CW_FAULT_RESET) != 0) {
                faultInjected = false;
                errorCode     = 0;
                statusword    = CIA402_SW_SWITCH_ON_DISABLED;
            } else {
                statusword   = cast(ushort)(CIA402_SW_SWITCH_ON_DISABLED | CIA402_SW_BIT_FAULT);
                actualVel    = 0;
                actualTorque = 0;
            }
        } else {
            const ushort cmdMask = cast(ushort)(rx.controlword & 0x000F);
            if ((rx.controlword & 0x0002) == 0) {
                statusword   = CIA402_SW_SWITCH_ON_DISABLED;
                actualVel    = 0;
                actualTorque = 0;
            } else if (cmdMask == 0x0006) {
                statusword   = CIA402_SW_READY_TO_SWITCH_ON;
                actualVel    = 0;
                actualTorque = 0;
            } else if (cmdMask == 0x0007) {
                statusword   = CIA402_SW_SWITCHED_ON;
                actualVel    = 0;
                actualTorque = 0;
                activeGoalPos = actualPos;
            } else if (cmdMask == 0x000F) {
                ushort sw = CIA402_SW_OPERATION_ENABLED;
                const double dt = dtSec > 0.0 ? dtSec : 0.001;
                const double maxVel = rx.profileVel > 0 ? cast(double)rx.profileVel : 20_000.0;

                if (modeDisp == CIA402_MODE_PV) {
                    actualVel    = rx.targetVel;
                    int delta    = cast(int)(cast(double)actualVel * dt);
                    if (delta == 0 && actualVel != 0) delta = actualVel > 0 ? 1 : -1;
                    actualPos   += delta;
                    actualTorque = cast(short)((actualVel > 0 ? 180 : (actualVel < 0 ? -180 : 0)));
                    if (actualVel == 0) sw |= CIA402_SW_BIT_TARGET_REACHED;
                } else if (modeDisp == CIA402_MODE_CSP) {
                    int prevPos  = actualPos;
                    actualPos    = rx.targetPos;
                    actualVel    = cast(int)(cast(double)(actualPos - prevPos) / dt);
                    actualTorque = cast(short)(actualVel != 0 ? 220 : 15);
                    if (actualPos == rx.targetPos) sw |= CIA402_SW_BIT_TARGET_REACHED;
                } else if (modeDisp == CIA402_MODE_HM) {
                    if ((rx.controlword & CIA402_CW_BIT_NEW_SETPOINT) != 0) {
                        actualPos    = 0;
                        actualVel    = 0;
                        actualTorque = 10;
                        activeGoalPos = 0;
                        sw |= cast(ushort)(CIA402_SW_BIT_TARGET_REACHED | CIA402_SW_BIT_SETPOINT_ACK);
                    }
                } else {
                    // Profile Position (Mode 1)
                    if ((rx.controlword & CIA402_CW_BIT_NEW_SETPOINT) != 0) {
                        activeGoalPos = rx.targetPos;
                        sw |= CIA402_SW_BIT_SETPOINT_ACK;
                    }
                    const int rem = activeGoalPos - actualPos;
                    int stepPulses = cast(int)(maxVel * dt);
                    if (stepPulses < 1) stepPulses = 1;
                    if (rem == 0) {
                        actualVel    = 0;
                        actualTorque = 12;
                        sw |= CIA402_SW_BIT_TARGET_REACHED;
                    } else if (rem > 0) {
                        const int adv = rem < stepPulses ? rem : stepPulses;
                        actualPos   += adv;
                        actualVel    = cast(int)(cast(double)adv / dt);
                        actualTorque = 310;
                        if (actualPos == activeGoalPos) sw |= CIA402_SW_BIT_TARGET_REACHED;
                    } else {
                        const int adv = (-rem) < stepPulses ? (-rem) : stepPulses;
                        actualPos   -= adv;
                        actualVel    = -cast(int)(cast(double)adv / dt);
                        actualTorque = -310;
                        if (actualPos == activeGoalPos) sw |= CIA402_SW_BIT_TARGET_REACHED;
                    }
                }
                statusword = sw;
            }
        }

        Cia402WireIn tx;
        tx.statusword    = statusword;
        tx.errorCode     = errorCode;
        tx.actualPos     = actualPos;
        tx.actualVel     = actualVel;
        tx.actualTorque  = actualTorque;
        tx.modeDisp      = modeDisp;
        tx.digitalInputs = digitalInputs;
        return tx;
    }
}

static assert(__traits(compiles, () nothrow @nogc {
    Cia402Sequencer seq;
    DriveCommandInput cmd;
    Cia402WireIn fb;
    auto outPdo = seq.step(cmd, fb, 0.001);
    SimCia402DrivePlant plant;
    auto inPdo = plant.step(outPdo, 0.001);
    cast(void)inPdo;
}));
