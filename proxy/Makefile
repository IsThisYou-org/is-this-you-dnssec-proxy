CC ?= gcc
CFLAGS ?= -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Wpedantic -Wno-deprecated-declarations -pthread
CPPFLAGS += $(shell pkg-config --cflags ldns 2>/dev/null)
LDFLAGS ?=
LDLIBS ?= $(shell pkg-config --libs ldns 2>/dev/null) -lssl -lcrypto -pthread

SRCS = src/log.c src/json.c src/b64.c src/name.c src/token.c src/priv.c src/crypto.c src/sign.c \
	src/denial.c src/http.c src/config.c src/rtt.c src/upstream.c src/answer.c src/serve.c \
	src/knot.c src/notify.c
OBJS = $(SRCS:src/%.c=build/%.o)

.PHONY: all test clean

all: ity-proxy

ity-proxy: build/main.o $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

build/%.o: src/%.c src/ity.h
	mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -Isrc -c -o $@ $<

test: tests/test_json tests/test_name tests/test_token tests/test_priv tests/test_sign tests/test_rtt tests/test_knot
	./tests/test_json
	./tests/test_name
	./tests/test_token
	./tests/test_priv
	./tests/test_sign
	./tests/test_rtt
	./tests/test_knot

tests/test_json: tests/test_json.c src/json.c src/json.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_json.c src/json.c

tests/test_name: tests/test_name.c src/name.c src/name.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_name.c src/name.c

tests/test_token: tests/test_token.c src/token.c src/ity.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -Isrc -o $@ tests/test_token.c src/token.c $(LDLIBS)

tests/test_priv: tests/test_priv.c src/priv.c src/log.c src/ity.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -Isrc -o $@ tests/test_priv.c src/priv.c src/log.c $(LDLIBS)

tests/test_sign: tests/test_sign.c src/crypto.c src/sign.c src/log.c src/b64.c src/json.c src/config.c src/denial.c src/knot.c src/ity.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -Isrc -o $@ tests/test_sign.c src/crypto.c src/sign.c src/log.c src/b64.c src/json.c src/config.c src/denial.c src/knot.c $(LDLIBS)

tests/test_rtt: tests/test_rtt.c src/rtt.c src/rtt.h
	$(CC) $(CFLAGS) -Isrc -o $@ tests/test_rtt.c src/rtt.c

tests/test_knot: tests/test_knot.c src/knot.c src/notify.c src/log.c src/ity.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -Isrc -o $@ tests/test_knot.c src/knot.c src/notify.c src/log.c $(LDLIBS)

clean:
	rm -rf build ity-proxy tests/test_json tests/test_name tests/test_token tests/test_priv tests/test_sign tests/test_rtt tests/test_knot
