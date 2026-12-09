# QuantaVNC server container
#
# Runs a virtual X display (Xvfb) shared by x0vncserver, offering only
# post-quantum (ML-KEM + ML-DSA) security types.
#
#   docker run -p 5900:5900 -e VNC_PASSWORD=... ghcr.io/dyber-pqc/quantavnc
#
# Build from the repository root:
#
#   docker build -f docker/Dockerfile -t quantavnc .

FROM ubuntu:24.04 AS build

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git cmake ninja-build g++ pkg-config gettext \
      libpixman-1-dev libjpeg-turbo8-dev libgnutls28-dev nettle-dev \
      libgmp-dev zlib1g-dev libpam0g-dev uuid-dev \
      libx11-dev libxext-dev libxtst-dev libxdamage-dev libxfixes-dev \
      libxrandr-dev libxi-dev \
    && rm -rf /var/lib/apt/lists/*

ARG LIBOQS_REF=main
RUN git clone --depth 1 --branch "${LIBOQS_REF}" \
      https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
    && cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja \
      -DCMAKE_INSTALL_PREFIX=/usr/local \
      -DBUILD_SHARED_LIBS=ON \
      -DOQS_BUILD_ONLY_LIB=ON \
      -DOQS_USE_OPENSSL=OFF \
    && ninja -C /tmp/liboqs/build install \
    && ldconfig

COPY . /src

RUN cmake -S /src -B /build -GNinja \
      -DCMAKE_BUILD_TYPE=Release \
      -DENABLE_PQC=ON \
      -DENABLE_NETTLE=ON \
      -DENABLE_GNUTLS=ON \
      -DENABLE_H264=OFF \
      -DENABLE_NLS=OFF \
      -DBUILD_VIEWER=OFF \
    && ninja -C /build x0vncserver vncpasswd

# Collect the binaries plus every non-glibc shared library they need
RUN mkdir -p /out/bin /out/lib \
    && cp /build/unix/x0vncserver/x0vncserver /build/unix/vncpasswd/vncpasswd \
          /out/bin/ \
    && for b in /out/bin/*; do \
         ldd "$b" | awk '/=> \// { print $3 }'; \
       done | sort -u \
       | grep -Ev '/(libc|libm|libdl|librt|libpthread|ld-linux[^/]*)\.so' \
       | xargs -r -I{} cp -L {} /out/lib/

FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

LABEL org.opencontainers.image.title="QuantaVNC" \
      org.opencontainers.image.description="Post-quantum VNC server (ML-KEM + ML-DSA) on a virtual X display" \
      org.opencontainers.image.source="https://github.com/dyber-pqc/QuantaVNC" \
      org.opencontainers.image.licenses="GPL-2.0-or-later"

RUN apt-get update && apt-get install -y --no-install-recommends \
      xvfb xterm \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/sh vnc \
    && install -d -m 0700 -o vnc -g vnc /home/vnc/.vnc

COPY --from=build /out/bin/ /opt/quantavnc/bin/
COPY --from=build /out/lib/ /opt/quantavnc/lib/
COPY docker/entrypoint.sh /usr/local/bin/quantavnc-entrypoint

RUN chmod 0755 /usr/local/bin/quantavnc-entrypoint

ENV PATH="/opt/quantavnc/bin:${PATH}" \
    LD_LIBRARY_PATH="/opt/quantavnc/lib"

USER vnc
WORKDIR /home/vnc

# Persist /home/vnc/.vnc to keep the server's ML-DSA identity key
VOLUME ["/home/vnc/.vnc"]
EXPOSE 5900

ENTRYPOINT ["/usr/local/bin/quantavnc-entrypoint"]
