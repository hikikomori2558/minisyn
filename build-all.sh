#!/bin/sh
# build-all.sh — автоматизированная кросс-компиляция minisyn под почти любой
# Linux-камень: x86, arm (всех поколений), mips/mipsel (в т.ч. без FPU),
# powerpc, m68k, sh4, riscv64 и прочие.
#
# Как: качает готовые статические musl-тулчейны с musl.cc (кэшируются
# в ./toolchains и качаются ровно один раз), собирает -Os -static -s.
# Режим `old` — uClibc-тулчейны с toolchains.bootlin.com: бинари под старые
# ядра (эпоха 2.4/ранних 2.6 — старые роутеры), на которых musl не взлетает.
# Ничего не устанавливает в систему, root не нужен, фреймворков нет.
# Зависимости: curl или wget, tar, gzip, xz, sha256sum (или shasum), file.
#
# Запуск:
#   ./build-all.sh                # все цели из списка ниже (musl)
#   ./build-all.sh old            # весь список под старые ядра (uClibc)
#   ./build-all.sh mips-linux-musl m68k-linux-musl   # только указанные
#   ./build-all.sh old mips32     # один uClibc: mips32 BE
#   TARGETS=... ./build-all.sh    # свой список целиком
# Результат: out/<triple>/minisyn (musl) и out/<arch>-uclibc/minisyn (old).
# sparc на musl.cc нет готового тулчейна — собрать musl-cross-make самому.
#
# Цепочка поставки (постулат 2.7): тарболлы тулчейнов пиннятся sha256 в
# toolchains/SHA256SUMS. Первый прогон нового тарболла фиксирует хэш (TOFU)
# с громким предупреждением — сверьте его из независимого источника; каждый
# следующий прогон строго сверяет, расхождение = стоп, а не тихая сборка.
# Артефакт каждой цели проверяется `file` на статичность: код возврата
# компилятора успехом сборки не считается.
set -eu

SRC=${SRC:-minisyn.c}
TC=${TC:-toolchains}          # кэш тулчейнов (можно вынести из репы)
OUT=${OUT:-out}
BASE=${BASE:-https://musl.cc}
BLBASE=${BLBASE:-https://toolchains.bootlin.com/downloads/releases/toolchains}
BLVER=${BLVER:-stable-2026.08-1}

# x86 десктопы/промышленники; arm: утюги, роутеры, малины; mips/ppc/m68k/sh:
# сетевое железо; riscv — новое дешёвое. sf = без FPU (soft-float).
DEFAULT_TARGETS="
x86_64-linux-musl
i486-linux-musl
i686-linux-musl
aarch64-linux-musl
arm-linux-musleabi
armv6-linux-musleabihf
armv7l-linux-musleabihf
mips-linux-musl
mipsel-linux-musl
mips-linux-muslsf
mipsel-linux-muslsf
powerpc-linux-musl
m68k-linux-musl
sh4-linux-musl
sh4eb-linux-musl
riscv64-linux-musl
"
# Ещё есть на musl.cc (допишите при нужде): mips64-linux-musl{,n32},
# mips64el-..., armeb-linux-musleabi, powerpc64{,le}-linux-musl,
# s390x-linux-musl, microblaze{,el}-linux-musl, or1k-linux-musl,
# x86_64-linux-muslx32, armv5l/armv7m/armv7r варианты.

# uClibc (Bootlin): под старые ядра 2.4/ранних 2.6 — старые роутеры и
# подобное железо, где musl-бинари не запускаются. Каталог Bootlin -> out/.
OLD_TARGETS="
x86-i686
armv5-eabi
armebv7-eabihf
mips32
mips32el
powerpc-440fp
sh-sh4
m68k-68xxx
"
# ещё на Bootlin: sh-sh4aeb, powerpc-e300c3, powerpc-e500mc, mips32r5el,
# mips32r6el, bfin, microblaze{be,el}, openrisc, sparcv8, arc-*

# -no-pie обязателен: static-pie от musl.cc падает на qemu/старых ядрах
# (нужен AT_RANDOM из ядра >=2.6.29) и не нужен на утюгах.
CFLAGS="-Os -static -no-pie -s -Wall -Wextra"

OLD=0
TARGETS=${TARGETS:-}
if [ $# -gt 0 ]; then
    if [ "$1" = old ]; then OLD=1; shift; fi
    [ $# -gt 0 ] && TARGETS="$*"
fi
[ -n "$TARGETS" ] || { [ "$OLD" = 1 ] && TARGETS=$OLD_TARGETS || TARGETS=$DEFAULT_TARGETS; }

fetch() { # $1=url $2=файл
    if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"
    else wget -q -O "$2" "$1"; fi
}

PIN=$TC/SHA256SUMS
hash256() { # $1=файл -> sha256 hex
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
    else shasum -a 256 "$1" | awk '{print $1}'; fi
}

fetch_pinned() { # $1=url $2=имя-тарболла(ключ пина) $3=файл
    fetch "$1" "$3"
    got=$(hash256 "$3")
    want=$(grep -s "  $2\$" "$PIN" | awk '{print $1}' | head -n 1)
    if [ -z "$want" ]; then
        printf 'TOFU: %s не зафиксирован. sha256 =\n  %s\n' "$2" "$got" >&2
        printf 'Сверьте хэш из независимого источника — он записан в %s\n' "$PIN" >&2
        printf '%s  %s\n' "$got" "$2" >> "$PIN"
    elif [ "$want" != "$got" ]; then
        printf 'ОТКАЗ: sha256(%s) = %s, зафиксирован %s\n' "$2" "$got" "$want" >&2
        printf 'Тулчейн не совпадает с зафиксированным — стоп (постулат 2.7)\n' >&2
        exit 1
    fi
}

# Успех сборки = статический бинарь нужной архитектуры, а не код возврата
# компилятора: деградация -static до динамики на каком-то тулчейне должна
# падать здесь, а не выясняться на железе (постулат 2.7 / мера 6.4).
verify_bin() { # $1=бинарь
    command -v file >/dev/null 2>&1 || {
        echo "нужна утилита file (мера 6.4: проверка артефакта обязательна)" >&2
        exit 1; }
    info=$(file -b "$1")
    case "$info" in
        *"statically linked"*) ;;
        *) printf 'ОТКАЗ: %s не статический: %s\n' "$1" "$info" >&2; exit 1 ;;
    esac
    printf '  ok: %s (%s)\n' "$(hash256 "$1")" "$info"
}

mkdir -p "$TC" "$OUT"
printf '%-28s %10s  %s\n' ЦЕЛЬ РАЗМЕР ФАЙЛ
for t in $TARGETS; do
    if [ "$OLD" = 1 ]; then
        # тулчейны Bootlin собраны под x86_64-хост; на arm-машине собирайте
        # в контейнере: docker run --rm --platform linux/amd64 -v "$PWD":/w -w /w \
        #   debian:stable-slim sh -c 'apt-get update -qq && apt-get install -y -qq curl xz-utils && cd /w && TC=/tmp/tc ./build-all.sh old'
        [ "$(uname -m)" = x86_64 ] || printf 'внимание: хост %s — тулчейны Bootlin под x86_64 (см. комментарий выше)\n' "$(uname -m)"
        # uClibc-тулчейн Bootlin: <arch>--uclibc--<версия>/{bin/*-gcc,...}
        tb=$TC/$t--uclibc--$BLVER
        if [ ! -d "$tb" ]; then
            printf 'качаю тулчейн (uclibc) %s ...\n' "$t"
            fetch_pinned "$BLBASE/$t/tarballs/$t--uclibc--$BLVER.tar.xz" \
                         "$t--uclibc--$BLVER.tar.xz" "$TC/$t.tar.xz"
            tar -xJf "$TC/$t.tar.xz" -C "$TC"
            rm -f "$TC/$t.tar.xz"
            # SDK Bootlin привязан к пути сборки — перебиваем на текущий
            [ -f "$tb/relocate-sdk.sh" ] && sh "$tb/relocate-sdk.sh" >/dev/null 2>&1 || true
        fi
        cc=""
        for c in "$tb"/bin/*-gcc; do [ -x "$c" ] && cc=$c && break; done
        [ -n "$cc" ] || { echo "$t: в $tb/bin нет *-gcc" >&2; exit 1; }
        od=$OUT/$t-uclibc
        mkdir -p "$od"
        # -Wall -Wextra: сборка обязана быть без предупреждений на любом камне.
        # set -- вместо голого $CFLAGS: word-splitting намеренный и локализованный
        # (SC2086), пробелов в флагах нет и не планируется.
        set -- $CFLAGS
        "$cc" "$@" -o "$od/minisyn" "$SRC"
        verify_bin "$od/minisyn"
        sz=$(wc -c < "$od/minisyn" | tr -d ' ')
        printf '%-28s %10s  %s\n' "$t-uclibc" "$sz" "$od/minisyn"
        continue
    fi
    tb=$TC/$t-cross
    if [ ! -x "$tb/bin/$t-cc" ]; then
        printf 'качаю тулчейн %s ...\n' "$t"
        fetch_pinned "$BASE/$t-cross.tgz" "$t-cross.tgz" "$TC/$t.tgz"
        tar -xzf "$TC/$t.tgz" -C "$TC"
        rm -f "$TC/$t.tgz"
    fi
    mkdir -p "$OUT/$t"
    # -Wall -Wextra: сборка обязана быть без предупреждений на любом камне.
    set -- $CFLAGS
    "$tb/bin/$t-cc" "$@" -o "$OUT/$t/minisyn" "$SRC"
    verify_bin "$OUT/$t/minisyn"
    sz=$(wc -c < "$OUT/$t/minisyn" | tr -d ' ')
    printf '%-28s %10s  %s\n' "$t" "$sz" "$OUT/$t/minisyn"
done
echo "готово: $OUT/<цель>/minisyn (статические, запускаются на голой системе)"
