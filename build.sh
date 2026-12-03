#!/usr/bin/env bash
# ==============================================================================
# MECH-MOTION // PURE DLANG GOLDMONT SSE4.2 BUILD & SELFTEST GATE (build.sh)
# Zero Python, Zero C Wrappers, Static Phobos/DRuntime, Bounded Checks Active
# ==============================================================================
set -euo pipefail
umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENDOR_ABI_DIR="$REPO_ROOT/vendor/mech_abi"
OUT_BIN="${OUT_BIN:-$REPO_ROOT/mech-motiond}"
BUILD_TMP="$(mktemp -d /tmp/mech-motion-build.XXXXXX)"
trap 'rm -rf "$BUILD_TMP"' EXIT

if [ ! -f "$VENDOR_ABI_DIR/ABI_VERSION" ]; then
    echo "[FAIL] Missing $VENDOR_ABI_DIR/ABI_VERSION" >&2
    exit 1
fi
EXPECTED_ABI_VER="$(sed -n 's/^MECH_ABI_VERSION=//p' "$VENDOR_ABI_DIR/ABI_VERSION")"

if [ -n "${MECH_ABI_DIR:-}" ]; then
    if [ -f "$MECH_ABI_DIR/source/mech/abi/shm.d" ]; then
        ABI_SRC_ROOT="$MECH_ABI_DIR/source"
    elif [ -f "$MECH_ABI_DIR/mech/abi/shm.d" ]; then
        ABI_SRC_ROOT="$MECH_ABI_DIR"
    else
        echo "[FAIL] Invalid MECH_ABI_DIR='$MECH_ABI_DIR'" >&2
        exit 1
    fi
else
    if ! (cd "$VENDOR_ABI_DIR" && tail -n +2 ABI_VERSION | sha256sum -c >/dev/null 2>&1); then
        echo "[FAIL] Vendored Mech-ABI SHA-256 manifest check failed" >&2
        exit 1
    fi
    if [ -d "$REPO_ROOT/../Mech-ABI/source/mech/abi" ]; then
        if ! (cd "$REPO_ROOT/../Mech-ABI/source" && tail -n +2 "$VENDOR_ABI_DIR/ABI_VERSION" | sha256sum -c >/dev/null 2>&1); then
            echo "[FAIL] Sibling ../Mech-ABI drifted from vendored ABI_VERSION" >&2
            exit 1
        fi
    fi
    ABI_SRC_ROOT="$VENDOR_ABI_DIR"
fi

ARCH="$(uname -m)"
CPU_FLAGS=()
if [ "$ARCH" = "x86_64" ]; then
    CPU_FLAGS=(-mcpu=goldmont -mattr=-avx,-avx2,-fma,-bmi,-bmi2,-lzcnt)
fi

GIT_COMMIT="$(git -C "$REPO_ROOT" rev-parse --short=7 HEAD 2>/dev/null || echo standalone)"
BUILD_UTC="$(TZ=UTC date +%Y-%m-%dT%H:%M:%SZ)"
cat > "$BUILD_TMP/build_info.d" <<EOF
module build_info;
enum string MECH_GIT_COMMIT = "${GIT_COMMIT}";
enum string MECH_BUILD_UTC  = "${BUILD_UTC}";
EOF

echo "[BUILD] Compiling mech-motiond (commit=$GIT_COMMIT arch=$ARCH abi=v${EXPECTED_ABI_VER})..."
ldc2 \
    -O3 \
    -release \
    -boundscheck=on \
    -wi \
    "${CPU_FLAGS[@]}" \
    -link-defaultlib-shared=false \
    -I="$REPO_ROOT/source" \
    -I="$BUILD_TMP" \
    -I="$ABI_SRC_ROOT" \
    "$BUILD_TMP/build_info.d" \
    "$ABI_SRC_ROOT/mech/abi/package.d" \
    "$ABI_SRC_ROOT/mech/abi/shm.d" \
    "$ABI_SRC_ROOT/mech/abi/io_shm.d" \
    "$ABI_SRC_ROOT/mech/abi/intercom.d" \
    "$ABI_SRC_ROOT/mech/abi/motion.d" \
    "$REPO_ROOT/source/core/cia402.d" \
    "$REPO_ROOT/source/core/raw_link.d" \
    "$REPO_ROOT/source/core/shm_bridge.d" \
    "$REPO_ROOT/source/config/motion_conf.d" \
    "$REPO_ROOT/source/transports/ethercat.d" \
    "$REPO_ROOT/source/transports/powerlink.d" \
    "$REPO_ROOT/source/transports/serial.d" \
    "$REPO_ROOT/source/selftest/runner.d" \
    "$REPO_ROOT/source/main.d" \
    -od="$BUILD_TMP/obj" \
    -of="$OUT_BIN.new" \
    -L=-lpthread \
    -L=-lrt \
    -L=-lm \
    -L=-ldl

if [ "$ARCH" = "x86_64" ]; then
    ISA_REGEX='%ymm|%zmm|\b(vmov[a-z0-9]*|vpxor[a-z0-9]*|vxorps|vxorpd|vpadd[a-z0-9]*|vpsub[a-z0-9]*|vpcmpeq[a-z0-9]*|vzeroupper|vzeroall|vfmadd[a-z0-9]*|vfmsub[a-z0-9]*|vfnmadd[a-z0-9]*|vfnmsub[a-z0-9]*|andn|bextr|blsi|blsmsk|blsr|shlx|shrx|sarx|mulx|rorx|bzhi|pdep|pext|lzcnt)\b'
    HITS="$(objdump -d "$OUT_BIN.new" | grep -Ec "$ISA_REGEX" || true)"
    if [ "$HITS" -ne 0 ]; then
        echo "[FAIL] Forbidden non-Goldmont instructions ($HITS hits) found in mech-motiond!" >&2
        exit 1
    fi
    echo "[PASS] Goldmont SSE4.2 ISA gate verified: 0 forbidden instructions in mech-motiond."
fi

if [ "${SKIP_SELFTEST:-0}" != "1" ]; then
    "$OUT_BIN.new" --selftest
fi

mv -f "$OUT_BIN.new" "$OUT_BIN"
echo "[BUILD] SUCCESS: $OUT_BIN"
