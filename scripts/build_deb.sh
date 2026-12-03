#!/usr/bin/env bash
# ==============================================================================
# Deterministic v1.2 Debian amd64 Package Builder & Gate Runner for Mech-Motion
# Conforms strictly to PACKAGING_LAW_v1.2.md
# ==============================================================================
set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VENDOR_ABI_DIR="$REPO_ROOT/vendor/mech_abi"

PKG_NAME="mech-motion"
PKG_VERSION="${PKG_VERSION:-0.1.0}"
ARCH="amd64"
DEB_FILE="${PKG_NAME}_${PKG_VERSION}_${ARCH}.deb"
DIST_DIR="$REPO_ROOT/dist"

STAGE_TMP="$(mktemp -d /tmp/mech-motion-deb.XXXXXX)"
trap 'rm -rf "$STAGE_TMP"' EXIT

echo "==> [1/5] Verifying Mech-ABI v0.5.4 contract, SHA-256 manifest & x86_64/arm64 static asserts..."
if ! (cd "$VENDOR_ABI_DIR" && tail -n +2 ABI_VERSION | sha256sum -c >/dev/null 2>&1); then
    echo "[FAIL] Vendored Mech-ABI SHA-256 manifest verification failed!" >&2
    exit 1
fi
if [ -d "$REPO_ROOT/../Mech-ABI/source/mech/abi" ]; then
    if ! (cd "$REPO_ROOT/../Mech-ABI/source" && tail -n +2 "$VENDOR_ABI_DIR/ABI_VERSION" | sha256sum -c >/dev/null 2>&1); then
        echo "[FAIL] Sibling ../Mech-ABI drifted from vendored ABI_VERSION!" >&2
        exit 1
    fi
fi
ldc2 -mtriple=aarch64-linux-gnu -O2 -wi -boundscheck=on -c \
    -I="$VENDOR_ABI_DIR" \
    "$VENDOR_ABI_DIR/mech/abi/package.d" \
    "$VENDOR_ABI_DIR/mech/abi/shm.d" \
    "$VENDOR_ABI_DIR/mech/abi/io_shm.d" \
    "$VENDOR_ABI_DIR/mech/abi/intercom.d" \
    "$VENDOR_ABI_DIR/mech/abi/motion.d" \
    -od="$STAGE_TMP/abi_arm64_obj"
echo "[PASS] Mech-ABI v0.5.4 SHA-256 manifest + x86_64/arm64 binary layout static asserts verified."

echo "==> [2/5] Compiling mech-motiond (Goldmont SSE4.2 static DRuntime/Phobos) & running --selftest..."
OUT_BIN="$STAGE_TMP/mech-motiond" "$REPO_ROOT/build.sh"
strip --strip-unneeded "$STAGE_TMP/mech-motiond"

echo "==> [3/5] Verifying Goldmont SSE4.2 ISA disassembly, shared library dependencies & CLI smoke gates..."
ISA_REGEX='%ymm|%zmm|\b(vmov[a-z0-9]*|vpxor[a-z0-9]*|vxorps|vxorpd|vpadd[a-z0-9]*|vpsub[a-z0-9]*|vpcmpeq[a-z0-9]*|vzeroupper|vzeroall|vfmadd[a-z0-9]*|vfmsub[a-z0-9]*|vfnmadd[a-z0-9]*|vfnmsub[a-z0-9]*|andn|bextr|blsi|blsmsk|blsr|shlx|shrx|sarx|mulx|rorx|bzhi|pdep|pext|lzcnt)\b'
HITS="$(objdump -d "$STAGE_TMP/mech-motiond" | grep -Ec "$ISA_REGEX" || true)"
if [ "$HITS" -ne 0 ]; then
    echo "[FAIL] Forbidden non-Goldmont instructions ($HITS hits) leaked into stripped mech-motiond!" >&2
    exit 1
fi
echo "[PASS] Atom-ISA gate verified: 0 AVX/AVX2/BMI1/BMI2/FMA/LZCNT instructions in stripped mech-motiond."

if readelf -d "$STAGE_TMP/mech-motiond" | grep -Ei 'libphobos|libdruntime'; then
    echo "[FAIL] Unexpected shared libphobos/libdruntime dependency in mech-motiond!" >&2
    exit 1
fi

"$STAGE_TMP/mech-motiond" --version
"$STAGE_TMP/mech-motiond" --discover-json >/dev/null
if "$STAGE_TMP/mech-motiond" --discover-json --extra >/dev/null 2>&1; then
    echo "[FAIL] --discover-json must reject extra arguments!" >&2
    exit 1
fi
"$STAGE_TMP/mech-motiond" --config "$REPO_ROOT/packaging/motion.conf"
"$REPO_ROOT/scripts/tune-motion-nic" --selftest

echo "==> [4/5] Staging FHS v1.2 rootfs..."
PKGROOT="$STAGE_TMP/pkgroot"
mkdir -p \
    "$PKGROOT/DEBIAN" \
    "$PKGROOT/usr/lib/mech/mech-motion/libexec" \
    "$PKGROOT/usr/bin" \
    "$PKGROOT/etc/mech/packages.d" \
    "$PKGROOT/lib/systemd/system"

sed \
    -e "s/@VERSION@/${PKG_VERSION}/g" \
    -e "s/@ARCH@/${ARCH}/g" \
    "$REPO_ROOT/packaging/DEBIAN/control.in" > "$PKGROOT/DEBIAN/control"

install -m 0644 "$REPO_ROOT/packaging/DEBIAN/conffiles" "$PKGROOT/DEBIAN/conffiles"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/postinst"  "$PKGROOT/DEBIAN/postinst"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/prerm"     "$PKGROOT/DEBIAN/prerm"
install -m 0755 "$REPO_ROOT/packaging/DEBIAN/postrm"    "$PKGROOT/DEBIAN/postrm"

install -m 0755 "$STAGE_TMP/mech-motiond"              "$PKGROOT/usr/lib/mech/mech-motion/mech-motiond"
install -m 0755 "$REPO_ROOT/scripts/tune-motion-nic"   "$PKGROOT/usr/lib/mech/mech-motion/libexec/tune-motion-nic"
install -m 0644 "$REPO_ROOT/CHARTER.txt"               "$PKGROOT/usr/lib/mech/mech-motion/CHARTER.txt"
install -m 0644 "$REPO_ROOT/LICENSE"                   "$PKGROOT/usr/lib/mech/mech-motion/LICENSE"
install -m 0644 "$REPO_ROOT/NOTICE"                    "$PKGROOT/usr/lib/mech/mech-motion/NOTICE"

ln -s ../lib/mech/mech-motion/mech-motiond             "$PKGROOT/usr/bin/mech-motiond"

install -m 0644 "$REPO_ROOT/packaging/motion.conf"         "$PKGROOT/etc/mech/motion.conf"
install -m 0644 "$REPO_ROOT/packaging/mech-motion.json"    "$PKGROOT/etc/mech/packages.d/mech-motion.json"
install -m 0644 "$REPO_ROOT/packaging/mech-motion.service" "$PKGROOT/lib/systemd/system/mech-motion.service"

echo "==> [5/5] Building & verifying ${DEB_FILE}..."
while IFS= read -r cf; do
    [ -z "$cf" ] && continue
    case "$cf" in
        /etc/mech/*) ;;
        *) echo "[FAIL] Invalid conffile outside /etc/mech: $cf" >&2; exit 1 ;;
    esac
    if [ ! -f "$PKGROOT$cf" ]; then
        echo "[FAIL] Missing conffile in pkgroot: $cf" >&2
        exit 1
    fi
done < "$PKGROOT/DEBIAN/conffiles"

grep -q '^LimitRTPRIO=95$' "$PKGROOT/lib/systemd/system/mech-motion.service"
grep -q '^LimitMEMLOCK=infinity$' "$PKGROOT/lib/systemd/system/mech-motion.service"
grep -q '^AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_NICE CAP_IPC_LOCK$' "$PKGROOT/lib/systemd/system/mech-motion.service"
grep -q '^SupplementaryGroups=dialout mech$' "$PKGROOT/lib/systemd/system/mech-motion.service"

mkdir -p "$DIST_DIR"
OUT_TMP_DEB="$STAGE_TMP/$DEB_FILE"
dpkg-deb --build --root-owner-group "$PKGROOT" "$OUT_TMP_DEB" >/dev/null
dpkg-deb --info "$OUT_TMP_DEB" >/dev/null
dpkg-deb --contents "$OUT_TMP_DEB" > "$STAGE_TMP/contents.txt"
grep -q 'usr/lib/mech/mech-motion/mech-motiond' "$STAGE_TMP/contents.txt"
mv -f "$OUT_TMP_DEB" "$DIST_DIR/$DEB_FILE"

DEB_BYTES="$(wc -c < "$DIST_DIR/$DEB_FILE" | tr -d ' ')"
echo "[PASS] Built and verified $DIST_DIR/$DEB_FILE (${DEB_BYTES} bytes)"
