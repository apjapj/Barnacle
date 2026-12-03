# Builds ClamAV from source on Alpine (musl). The result is bundled with its own
# musl loader and shared libraries, so it does not depend on QTS 4.3.6's glibc 2.21.
# pinned by digest (alpine:3.22); update deliberately
FROM alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
RUN apk add --no-cache build-base cmake ninja rust cargo python3 curl \
      openssl-dev zlib-dev bzip2-dev libxml2-dev pcre2-dev json-c-dev curl-dev ncurses-dev \
      check-dev file linux-headers smartmontools yara \
      flex bison pcre2-dev libgcrypt-dev libgpg-error-dev acl-dev attr-dev autoconf automake pkgconf
WORKDIR /work
# AIDE (file integrity checker) is not packaged for Alpine, so build it here.
ARG AIDE_VERSION=0.19.5
COPY checksums.sha256 /checksums.sha256
RUN cd /tmp && curl -sSfLO https://github.com/aide/aide/releases/download/v${AIDE_VERSION}/aide-${AIDE_VERSION}.tar.gz \
 && grep " aide-${AIDE_VERSION}.tar.gz$" /checksums.sha256 | sha256sum -c - \
 && tar xzf aide-${AIDE_VERSION}.tar.gz -C /tmp \
 && cd /tmp/aide-${AIDE_VERSION} \
 && ./configure --prefix=/usr --sysconfdir=/etc --with-zlib --with-gcrypt --without-curl --with-posix-acl --with-xattr \
 && make -j"$(nproc)" && make install \
 && mkdir -p /usr/share/licenses/aide && cp COPYING AUTHORS /usr/share/licenses/aide/ \
 && echo "${AIDE_VERSION}" > /usr/share/licenses/aide/VERSION \
 && cd / && rm -rf /tmp/aide-${AIDE_VERSION} && aide --version
