FROM alpine:3.24.4 AS build

RUN apk add --no-cache build-base linux-headers perl curl

WORKDIR /src

RUN curl -fsSL -o openssl.tar.gz https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz \
    && echo "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  openssl.tar.gz" | sha256sum -c \
    && tar -xzf openssl.tar.gz \
    && cd openssl-3.5.10 \
    && ./config no-shared no-tests no-zlib no-comp --prefix=/usr/local/static --libdir=lib \
    && make -j"$(nproc)" \
    && make install_sw

RUN curl -fsSL -o ldns.tar.gz https://www.nlnetlabs.nl/downloads/ldns/ldns-1.8.4.tar.gz \
    && echo "838b907594baaff1cd767e95466a7745998ae64bc74be038dccc62e2de2e4247  ldns.tar.gz" | sha256sum -c \
    && tar -xzf ldns.tar.gz \
    && cd ldns-1.8.4 \
    && ./configure --prefix=/usr/local/static --with-ssl=/usr/local/static \
        --disable-shared --enable-static --disable-ldns-config --disable-rpath \
        --disable-gost --disable-dsa --disable-ed25519 --disable-ed448 \
        --disable-dane --disable-dane-verify --disable-dane-ta-usage \
        --without-drill --without-examples \
    && make -j"$(nproc)" \
    && make install

COPY src/ /src/proxy/src/
COPY Makefile /src/proxy/Makefile
RUN make -C /src/proxy \
        CFLAGS="-std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Wno-deprecated-declarations -pthread" \
        CPPFLAGS="-I/usr/local/static/include" \
        LDFLAGS="-static -static-libgcc" \
        LDLIBS="/usr/local/static/lib/libldns.a /usr/local/static/lib/libssl.a /usr/local/static/lib/libcrypto.a -pthread" \
    && if readelf -d /src/proxy/ity-proxy 2>/dev/null | grep -q NEEDED; then \
         echo "expected a static binary"; readelf -d /src/proxy/ity-proxy; exit 1; \
       fi

FROM alpine:3.24.4

RUN if ! grep -q '/community$' /etc/apk/repositories; then \
        echo "https://dl-cdn.alpinelinux.org/alpine/v3.24/community" >> /etc/apk/repositories; \
    fi \
    && apk add --no-cache ca-certificates libcap su-exec \
    && addgroup -S -g 1000 ity \
    && adduser -S -D -H -u 1000 -G ity -s /sbin/nologin ity

COPY --from=build /src/proxy/ity-proxy /usr/local/bin/ity-proxy
COPY bin/ /usr/local/bin/
COPY inittab /etc/inittab
COPY build.txt /usr/local/etc/build.txt

RUN chmod 755 /usr/local/bin/ity-proxy /usr/local/bin/start_up /usr/local/bin/start_syslog /usr/local/bin/start_proxy \
    && setcap cap_net_bind_service=+ep /usr/local/bin/ity-proxy \
    && rm -rf /run /tmp \
    && ln -s /dev/shm /run \
    && ln -s /dev/shm /tmp \
    && mkdir -p /opt/data/logs \
    && chown ity:ity /opt/data

EXPOSE 53/tcp 53/udp
ENTRYPOINT ["/usr/local/bin/start_up"]
