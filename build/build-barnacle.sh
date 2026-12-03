#!/bin/sh
# Runs inside the build container. Usage: build-barnacle.sh <version>
set -eu
V=$1
OUT=/out/bundle
cd /work
[ -f clamav-$V.tar.gz ] || curl -sSfLO https://www.clamav.net/downloads/production/clamav-$V.tar.gz
# refuse sources whose checksum is not pinned in build/checksums.sha256
grep " clamav-$V.tar.gz$" /checksums.sha256 | sha256sum -c - || { echo "clamav-$V.tar.gz: checksum not pinned or wrong"; exit 1; }
rm -rf clamav-$V && tar xzf clamav-$V.tar.gz && cd clamav-$V
cmake -S . -B b -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/opt/barnacle \
  -DAPP_CONFIG_DIRECTORY=/opt/barnacle/etc -DDATABASE_DIRECTORY=/opt/barnacle/db \
  -DENABLE_MILTER=OFF -DENABLE_CLAMONACC=OFF -DENABLE_TESTS=OFF -DENABLE_MAN_PAGES=OFF \
  -DENABLE_SYSTEMD=OFF -DENABLE_JSON_SHARED=ON
cmake --build b -j"$(nproc)"
rm -rf /opt/barnacle && cmake --install b
rm -rf $OUT && mkdir -p $OUT/lib $OUT/libexec $OUT/bin $OUT/etc
cp -a /opt/barnacle/lib/*.so* $OUT/lib/ 2>/dev/null || true
cp -a /opt/barnacle/lib64/*.so* $OUT/lib/ 2>/dev/null || true
for d in bin sbin; do for f in /opt/barnacle/$d/*; do
  file "$f" | grep -q ELF && cp "$f" $OUT/libexec/; done; done
# Extra tools: curl (extra signature downloads, with a current CA bundle) and AIDE (file integrity)
cp /usr/bin/curl $OUT/libexec/
cp "$(command -v aide)" $OUT/libexec/
# smartctl (disk health) with its drive database; smartctl also has the database built in
cp "$(command -v smartctl)" $OUT/libexec/
# YARA 4.5 (runs the YARA Forge rules that ClamAV's own YARA parser skips)
cp "$(command -v yara)" "$(command -v yarac)" $OUT/libexec/
mkdir -p $OUT/share/smartmontools && cp /usr/share/smartmontools/drivedb.h $OUT/share/smartmontools/ 2>/dev/null || true
# Pull in every shared lib the binaries need (resolved by the musl loader)
for f in $OUT/libexec/* $OUT/lib/*.so*; do
  [ -f "$f" ] || continue
  LD_LIBRARY_PATH=$OUT/lib ldd "$f" 2>/dev/null | awk '/=>/{print $3}'
done | sort -u | while read l; do [ -f "$l" ] && cp -nL "$l" $OUT/lib/; done
cp -L /lib/ld-musl-x86_64.so.1 $OUT/lib/
cp /etc/ssl/certs/ca-certificates.crt $OUT/etc/
cp -a /opt/barnacle/etc/*.sample $OUT/etc/
[ -d /opt/barnacle/etc/certs ] && cp -a /opt/barnacle/etc/certs $OUT/etc/
mkdir -p $OUT/share/terminfo && for t in x/xterm x/xterm-256color v/vt100 v/vt220 l/linux s/screen d/dumb; do mkdir -p $OUT/share/terminfo/${t%/*}; cp -L /usr/share/terminfo/$t $OUT/share/terminfo/$t 2>/dev/null || cp -L /etc/terminfo/$t $OUT/share/terminfo/$t 2>/dev/null; done
echo $V > $OUT/VERSION
# --- licences of everything bundled -------------------------------------------------------
L=$OUT/share/licenses; rm -rf $L; mkdir -p $L/clamav $L/aide
cp -a /work/clamav-$V/COPYING.txt $L/clamav/ 2>/dev/null; cp -a /work/clamav-$V/COPYING $L/clamav/COPYING.d 2>/dev/null
cp -a /usr/share/licenses/aide/. $L/aide/
{
  echo "Third-party components bundled in this package"
  echo "================================================"
  echo
  echo "ClamAV $V        GPL-2.0-only (with components under their own licences, see clamav/)  https://www.clamav.net/"
  echo "  Source: https://www.clamav.net/downloads/production/clamav-$V.tar.gz"
  echo "AIDE $(cat /usr/share/licenses/aide/VERSION)         GPL-2.0-or-later                       https://aide.github.io/"
  echo "  Source: https://github.com/aide/aide/releases/download/v$(cat /usr/share/licenses/aide/VERSION)/aide-$(cat /usr/share/licenses/aide/VERSION).tar.gz"
  echo "CA certificates   MPL-2.0                                  Alpine ca-certificates"
  echo
  echo "Shared libraries and tools from Alpine Linux $(cat /etc/alpine-release) (source: https://gitlab.alpinelinux.org/alpine/aports):"
  echo
} > $L/THIRD_PARTY.txt
pk=""
for f in $OUT/lib/* $OUT/libexec/curl $OUT/libexec/smartctl $OUT/libexec/yara; do
  b=$(basename "$f"); case $b in libclam*|libfreshclam*) continue;; esac
  src=$(ls /lib/$b /usr/lib/$b /usr/bin/$b /usr/sbin/$b 2>/dev/null | head -1); [ -n "$src" ] || continue
  o=$(apk info -q --who-owns "$src" 2>/dev/null | head -1); [ -n "$o" ] || continue
  n=$(apk info -q -d "${o%-*-*}" >/dev/null 2>&1 && echo "${o%-*-*}")
  lic=$(apk info -a "${o%-*-*}" 2>/dev/null | sed -n '/license:/{n;p;q}')
  web=$(apk info -a "${o%-*-*}" 2>/dev/null | sed -n '/webpage:/{n;p;q}')
  ver=$(apk list -I "$o" 2>/dev/null | head -1 | awk '{print $1}')
  printf "%-22s %-36s %-52s %s\n" "$b" "${ver:-$o}" "$lic" "$web" >> $L/THIRD_PARTY.txt
  echo "$lic" | tr ' ()' '\n\n\n' | grep -vE '^(AND|OR|WITH|)$' >> $L/.spdx
  pk="$pk ${o%-*-*}"
done
# standard licence texts (SPDX) for every licence named above, plus GPL/LGPL family
mkdir -p $L/spdx
for id in $( (cat $L/.spdx; echo MPL-2.0) | sort -u); do
  case $id in curl|bzip2-1.0.6|X11|Zlib|*-only|*-or-later|MIT|BSD-*|Apache-*|0BSD|MPL-*) ;; Public-Domain) continue;; *) ;; esac
  curl -sSfL -m 60 -o "$L/spdx/$id.txt" "https://raw.githubusercontent.com/spdx/license-list-data/main/text/$id.txt" 2>/dev/null \
    || echo "missing SPDX text: $id" >> $L/THIRD_PARTY.txt
done
rm -f $L/.spdx
echo >> $L/THIRD_PARTY.txt
echo "Licence texts: clamav/ and aide/ (from the source tarballs), spdx/ (standard texts for each" >> $L/THIRD_PARTY.txt
echo "licence listed). Copyright notices of each library are in its source package (aports link above)." >> $L/THIRD_PARTY.txt
chown -R "${HOST_UID:-0}:${HOST_GID:-0}" /out
