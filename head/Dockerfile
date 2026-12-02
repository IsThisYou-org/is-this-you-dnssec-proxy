FROM alpine:3.24.4

RUN if ! grep -q '/community$' /etc/apk/repositories; then \
        echo "https://dl-cdn.alpinelinux.org/alpine/v3.24/community" >> /etc/apk/repositories; \
    fi \
    && apk add --no-cache python3 py3-gunicorn py3-cryptography su-exec \
    && addgroup -S -g 1000 ity \
    && adduser -S -D -H -u 1000 -G ity -s /sbin/nologin ity

WORKDIR /opt/ity
COPY ity/ /opt/ity/ity/
COPY gunicorn.conf.py /opt/ity/gunicorn.conf.py
COPY bin/ /usr/local/bin/
COPY inittab /etc/inittab
COPY build.txt /usr/local/etc/build.txt

RUN chmod 755 /usr/local/bin/start_up /usr/local/bin/start_syslog /usr/local/bin/start_head \
    && rm -rf /run /tmp \
    && ln -s /dev/shm /run \
    && ln -s /dev/shm /tmp \
    && mkdir -p /opt/data/logs /opt/data/nginx \
    && chown -R ity:ity /opt/data /opt/ity

ENV PYTHONPATH=/opt/ity \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/dev/shm \
    TMPDIR=/dev/shm \
    ITY_DB=/opt/data/ity.sqlite \
    ITY_NGINX_MAP=/opt/data/nginx/ity-tokens.conf \
    ITY_BIND=0.0.0.0:8080

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/start_up"]
