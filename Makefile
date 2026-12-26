# minisyn — сборка/тест/чистка
# Прод-флаги совпадают с build-all.sh; -static на macOS не линкуется —
# для локальной (не-релизной) сборки опустите LDFLAGS.

CC      ?= cc
CFLAGS  ?= -Os -Wall -Wextra -Wpedantic
LDFLAGS ?= -static -no-pie -s

BIN     := minisyn
TESTBIN := /tmp/minisyn_tests

.PHONY: all test clean cross

all: $(BIN)

$(BIN): minisyn.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

test: $(TESTBIN)
	$(TESTBIN)

$(TESTBIN): minisyn.c tests/test_parse.c
	$(CC) -Wall -Wextra -Wpedantic -Os -o $@ tests/test_parse.c

# кросс-матрица (23 цели, musl+uClibc) — требует скачиваемых тулчейнов,
# см. build-all.sh; артефакты проверяются file+sha256 автоматически
cross:
	./build-all.sh

clean:
	rm -f $(BIN) out/*/minisyn out/*-uclibc/minisyn out-uclibc/*/minisyn
