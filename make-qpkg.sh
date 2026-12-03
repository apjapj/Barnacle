#!/usr/bin/env bash
# Build Barnacle (ClamAV + tools for QTS) and package it as a QPKG.
# Usage: QNAP_HOST=admin@my-nas.example.com ./make-qpkg.sh [clamav-version]   (default: newest on clamav.net)
# Needs Docker on the build machine and SSH access to a QNAP with QDK installed (it provides qbuild).
# The Barnacle version comes from the BARNACLE_VERSION file.
set -euo pipefail
cd "$(dirname "$0")"
HOST=${QNAP_HOST:?set QNAP_HOST, e.g. QNAP_HOST=admin@my-nas.example.com}
WORKDIR=${QNAP_WORKDIR:-/share/CACHEDEV1_DATA/barnacle-build}
# this folder is deleted on the NAS: only accept a dedicated build folder
case $WORKDIR in /share/*/barnacle-build|/share/*/barnacle-build-*) ;; *) echo "QNAP_WORKDIR must be /share/<volume>/barnacle-build[-name]"; exit 1;; esac
case $WORKDIR in *..*|*[!A-Za-z0-9/_.-]*) echo "QNAP_WORKDIR may only contain letters, digits, / _ . - (no ..)"; exit 1;; esac
. build/versions.env
V=${1:-$CLAMAV_VERSION}   # default: the version recorded in build/versions.env
BV=$(cat BARNACLE_VERSION)
echo "== Barnacle $BV with ClamAV $V"

docker build -q --build-arg AIDE_VERSION="$AIDE_VERSION" -t barnacle-build build >/dev/null
mkdir -p out cache
docker run --rm -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -v "$PWD/cache:/work" -v "$PWD/out:/out" -v "$PWD/build/build-barnacle.sh:/b.sh:ro" \
    -v "$PWD/build/checksums.sha256:/checksums.sha256:ro" \
    barnacle-build sh /b.sh "$V" > out/build.log 2>&1 || { tail -30 out/build.log; exit 1; }

S=out/stage/Barnacle
rm -rf out/stage && mkdir -p "$S"
cp -a qpkg/. "$S/"
sed -i "s/@BARNACLE_VERSION@/$BV/" "$S/qpkg.cfg"
cp BARNACLE_VERSION "$S/shared/"
cp -a out/bundle/lib out/bundle/libexec out/bundle/share out/bundle/VERSION "$S/shared/"
cp LICENSE THIRD_PARTY.md "$S/shared/share/"
mkdir -p "$S/shared/etc" && cp -a out/bundle/etc/. "$S/shared/defaults/"
# certs the binaries look up under etc/ at runtime
cp -a out/bundle/etc/ca-certificates.crt "$S/shared/etc/"
[ -d out/bundle/etc/certs ] && cp -a out/bundle/etc/certs "$S/shared/etc/"
mkdir -p "$S/x86_64" "$S/config"
# every script and page must be executable (cron and the web server run them directly)
find "$S/shared" -maxdepth 2 \( -name '*.sh' -o -name '*.cgi' -o -name '_wrapper' \) -exec chmod 755 {} +

ssh "$HOST" "rm -rf $WORKDIR && mkdir -p $WORKDIR"
tar --owner=0 --group=0 -C out/stage -czf - Barnacle | ssh "$HOST" "cd $WORKDIR && tar xzf - && cd Barnacle && /share/CACHEDEV1_DATA/.qpkg/QDK/bin/qbuild" | tail -5
scp -q "$HOST:$WORKDIR/Barnacle/build/*.qpkg" out/
ssh "$HOST" "rm -rf $WORKDIR"
# record what this build bundles (compared with upstream by the daily GitHub check)
sed -n '/Shared libraries/,$p' out/bundle/share/licenses/THIRD_PARTY.txt | awk 'NF>=3 && $2 ~ /-r[0-9]+$/ {print $2}' | sort -u > build/bundled-packages.txt
sed -i "s/^CLAMAV_VERSION=.*/CLAMAV_VERSION=$V/" build/versions.env
ls -l "out/Barnacle_$BV.qpkg"
