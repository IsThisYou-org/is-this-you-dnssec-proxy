FROM alpine:3.24 AS build

RUN apk add --no-cache build-base ldns-dev openssl-dev pkgconf

WORKDIR /src

COPY src/ /src/proxy/src/
COPY Makefile /src/proxy/Makefile
RUN make -C /src/proxy

FROM alpine:3.24

RUN apk add --no-cache ca-certificates knot knot-utils su-exec ldns libssl3 libcrypto3 \
    && addgroup -S -g 1000 ity \
    && adduser -S -D -H -u 1000 -G ity -s /sbin/nologin ity

COPY --from=build /src/proxy/ity-proxy /usr/local/bin/ity-proxy
COPY bin/ /usr/local/bin/
COPY inittab /etc/inittab
COPY build.txt /usr/local/etc/build.txt

RUN chmod 755 /usr/local/bin/ity-proxy /usr/local/bin/start_up /usr/local/bin/start_syslog /usr/local/bin/start_proxy \
        /usr/local/bin/start_knot \
    && rm -rf /run /tmp \
    && ln -s /dev/shm /run \
    && ln -s /dev/shm /tmp \
    && mkdir -p /opt/data/logs /opt/data/knot \
    && chown ity:ity /opt/data /opt/data/knot

EXPOSE 53/tcp 53/udp
CMD ["/usr/local/bin/start_up"]
