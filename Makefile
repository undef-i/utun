CC = gcc
CFLAGS = -O3 -std=gnu11 -Wall -Wextra -Isrc
ARCH := $(shell $(CC) -dumpmachine | cut -d- -f1)
ifeq ($(ARCH),x86_64)
utun: src/utun.c src/aegis256.c src/aegis256.h
	$(CC) $(CFLAGS) src/utun.c src/aegis256.c -pthread -o $@
else ifeq ($(ARCH),aarch64)
LIBAEGIS_SRC := $(wildcard ext/libaegis/src/*/*.c)
utun: src/utun.c src/aegis256.c src/aegis256.h
	$(CC) $(CFLAGS) -Iext/libaegis/src/include src/utun.c src/aegis256.c $(LIBAEGIS_SRC) -pthread -o $@
else
utun: src/utun.c src/aegis256.c src/aegis256.h
	$(CC) $(CFLAGS) src/utun.c src/aegis256.c -pthread -o $@
endif
clean:
	rm -f utun
