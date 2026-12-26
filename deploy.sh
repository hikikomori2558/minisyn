#!/usr/bin/env bash
# deploy.sh — раскатка minisyn по авторизованному парку машин через SSH.
#
# Сценарий: работа по договору, заказчик выдал доступы к своим устройствам.
# hosts.txt перечисляет эти устройства, загрузчик сам подбирает бинарь под
# архитектуру каждого хоста, раскладывает, проверяет запуск, умеет гнать
# скан и забирать результаты и полностью всё удалять.
#
# Наминательно открыто: вход только по выданным доступам (ключ или пароль),
# никаких бэкдоров/маскировки/скрытой персистентности — все действия видны
# в auth-логах хостов, `clean` удаляет всё подчистую. Это инструмент
# администрирования, а не имплант.
#
# Утюжестойкость: файлы передаются через "cat > файл" поверх ssh — работает
# против Dropbear и BusyBox без sftp-server (обычный scp новых OpenSSH там
# не умеет). Команды на хосте — только uname/mkdir/chmod/rm/cat и od, причём
# если od урезан и порядок байтов не определился, бинарь подбирается
# пробным запуском (LE/BE сосед + мягкий armv4-фолбэк). Требования к хосту:
# Linux 2.6+, sshd (openssh или dropbear), записываемый /tmp (RDIR можно
# переопределить, если /tmp — крошечный tmpfs).
#
# hosts.txt (обязательно chmod 600 — там секреты), строки:
#   ip[:порт] юзер доступ
# например:
#   192.168.1.10       root /path/to/id_ed25519       # ключ (без парольной фразы или через agent)
#   192.168.1.11:2222  admin пароль_выданный_заказчиком # пароль: нужен sshpass
#
# Команды:
#   ./deploy.sh push                              # разложить бинарь+targets, тест запуска
#   ./deploy.sh run "10.0.0.0/16 6379,27017 100"  # скан на каждом хосте, результаты сюда
#   ./deploy.sh clean                             # удалить RDIR со всех хостов
# Перед push запустите ./build-all.sh (бинари под нужные архитектуры).
# Переменные окружения: HOSTS, RDIR=/tmp/minisyn, OUT=out, RESULTS=results, MAXJ=8
set -u
HOSTS=${HOSTS:-hosts.txt}
RDIR=${RDIR:-/tmp/minisyn}
OUT=${OUT:-out}
RESULTS=${RESULTS:-results}
MAXJ=${MAXJ:-8}
LOG=deploy.log
OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 -o LogLevel=ERROR)

say() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
die() { echo "deploy: $*" >&2; exit 1; }

hssh() { # ip порт юзер доступ + команда
  local ip=$1 port=$2 user=$3 auth=$4; shift 4
  if [[ $auth == /* ]]; then
    ssh "${OPTS[@]}" -p "$port" -i "$auth" -l "$user" "$ip" "$@"
  else
    command -v sshpass >/dev/null 2>&1 || { echo "$ip: нет sshpass (установите)" >&2; return 9; }
    SSHPASS=$auth sshpass -e ssh "${OPTS[@]}" -p "$port" -l "$user" "$ip" "$@"
  fi
}

hput() { # ip порт юзер доступ локальный-файл удалённый-путь; cat поверх ssh
  local ip=$1 port=$2 user=$3 auth=$4 src=$5 dst=$6
  if [[ $auth == /* ]]; then
    ssh "${OPTS[@]}" -p "$port" -i "$auth" -l "$user" "$ip" "cat > $dst" < "$src"
  else
    SSHPASS=$auth sshpass -e ssh "${OPTS[@]}" -p "$port" -l "$user" "$ip" "cat > $dst" < "$src"
  fi
}

# тот же камень, обратный порядок байтов
flip_endian() {
  case $1 in
    mips-linux-musl)    echo mipsel-linux-musl;;
    mipsel-linux-musl)  echo mips-linux-musl;;
    mips64-linux-musl)  echo mips64el-linux-musl;;
    mips64el-linux-musl) echo mips64-linux-musl;;
    aarch64-linux-musl) echo aarch64_be-linux-musl;;
    aarch64_be-linux-musl) echo aarch64-linux-musl;;
    armv7l-linux-musleabihf|armv6-linux-musleabihf) echo armeb-linux-musleabihf;;
    armeb-linux-musleabihf) echo armv7l-linux-musleabihf;;
    arm-linux-musleabi) echo armeb-linux-musleabi;;
    armeb-linux-musleabi) echo arm-linux-musleabi;;
    powerpc64-linux-musl) echo powerpc64le-linux-musl;;
    powerpc64le-linux-musl) echo powerpc64-linux-musl;;
    sh4-linux-musl)     echo sh4eb-linux-musl;;
    sh4eb-linux-musl)   echo sh4-linux-musl;;
  esac
}

# мягкий фолбэк для arm: armv4-softfloat бинарь исполняется на любых 32-бит arm
lowarm() {
  case $1 in
    armv7l-linux-musleabihf|armv6-linux-musleabihf) echo arm-linux-musleabi;;
    armeb-linux-musleabihf) echo armeb-linux-musleabi;;
  esac
}

# uClibc-вариант под старые ядра (2.4/ранние 2.6, эпоха старых роутеров),
# собранный ./build-all.sh old; пусто — если для камня uClibc не нужен/нет
old_variant() { # $1 uname -m, $2 байт порядка байтов
  case $1 in
    i?86) echo x86-i686;;
    aarch64*) return 1;;    # aarch64-ядра все новые, стареть не могут
    armv7*|armv6*|armv5*|arm*) case $1 in *b) echo armebv7-eabihf;; *) echo armv5-eabi;; esac;;
    mips)  [ "$2" = 01 ] && echo mips32el || echo mips32;;
    mipsel) echo mips32el;;
    sh4eb) echo sh-sh4aeb;;
    sh4*)  echo sh-sh4;;
    m68k)  echo m68k-68xxx;;
    powerpc*|ppc*) echo powerpc-440fp;;
    *) return 1;;
  esac
}

isnum() { case $1 in ''|*[!0-9]*) return 1;; esac; return 0; }

# uname -m + байт порядка байтов ELF удалённого шелла (01 LE / 02 BE) -> цель сборки
map_triple() {
  local m=$1 e=${2:-01}
  case $m in
    x86_64) echo x86_64-linux-musl;;
    i?86)   echo i486-linux-musl;;
    aarch64)      [ "$e" = 02 ] && echo aarch64_be-linux-musl || echo aarch64-linux-musl;;
    armv7*) case $m in *b) echo armeb-linux-musleabihf;; *) echo armv7l-linux-musleabihf;; esac;;
    armv6*) case $m in *b) echo armeb-linux-musleabihf;; *) echo armv6-linux-musleabihf;; esac;;
    arm*)   case $m in *b) echo armeb-linux-musleabi;;  *) echo arm-linux-musleabi;; esac;;
    mips64) [ "$e" = 01 ] && echo mips64el-linux-musl || echo mips64-linux-musl;;
    mips)   [ "$e" = 01 ] && echo mipsel-linux-musl    || echo mips-linux-musl;;
    powerpc|ppc)   echo powerpc-linux-musl;;
    powerpc64|ppc64) [ "$e" = 01 ] && echo powerpc64le-linux-musl || echo powerpc64-linux-musl;;
    m68k)   echo m68k-linux-musl;;
    sh4eb)  echo sh4eb-linux-musl;;
    sh4*)   echo sh4-linux-musl;;
    riscv64) echo riscv64-linux-musl;;
    s390x)  echo s390x-linux-musl;;
    *) return 1;;
  esac
}

do_host() { # ip:порт юзер доступ режим [аргументы сканера]
  local ipport=$1 user=$2 auth=$3 mode=$4 args=${5-}
  local ip=${ipport%%:*} port=${ipport#*:}
  [ "$port" = "$ipport" ] && port=22
  local m e t k
  case $mode in
  push)
    # одним заходом: архитектура, версия ядра, порядок байтов удалённого шелла
    # (на урезанном busybox od может не суметь — тогда пусто, и бинарь подберёт
    # пробный запуск ниже)
    info=$(hssh "$ip" "$port" "$user" "$auth" \
      'echo m=$(uname -m); echo k=$(uname -r); echo e=$(od -An -tx1 -N6 /proc/self/exe 2>/dev/null | tr -d " " | tail -c 2)') \
      || { say "$ip: SSH-доступ не получен"; return 1; }
    m= k= e=
    while IFS= read -r line; do
      case $line in
        m=*) m=${line#m=} ;;
        k=*) k=${line#k=} ;;
        e=*) e=${line#e=} ;;
      esac
    done <<< "$info"
    case $e in *1) e=01;; *2) e=02;; *) e=;; esac   # busybox od без ведущего нуля
    # ядро старше 2.6 -> musl-бинарю там делать нечего, uClibc идёт первым
    local kmaj=${k%%.*} kmin=${k#*.} oldk=0
    kmin=${kmin%%.*}
    if isnum "$kmaj" && isnum "$kmin"; then
      if [ "$kmaj" -lt 2 ] || { [ "$kmaj" = 2 ] && [ "$kmin" -lt 6 ]; }; then oldk=1; fi
    fi
    t=$(map_triple "$m" "$e") || { say "$ip: неизвестная архитектура '$m'"; return 1; }
    # кандидаты: основной, обратный порядок байтов, мягкий armv4-фолбэк, uClibc
    local cands="" mcands="" ocand="" c ov
    ov=$(old_variant "$m" "$e") && ocand="$ov-uclibc"
    for c in "$t" "$(flip_endian "$t")" "$(lowarm "$t")" "$(lowarm "$(flip_endian "$t")")"; do
      [ -n "$c" ] || continue
      case " $mcands " in *" $c "*) continue;; esac
      [ -f "$OUT/$c/minisyn" ] && mcands="$mcands $c"
    done
    [ -n "$ocand" ] && [ -f "$OUT/$ocand/minisyn" ] || ocand=""
    if [ "$oldk" = 1 ]; then cands="${ocand:+$ocand }$mcands"; else cands="$mcands${ocand:+ $ocand}"; fi
    [ -n "$cands" ] || { say "$ip: нет бинарей для $t${ocand:+ (uclibc: $ocand)} — соберите: ./build-all.sh $t (или ./build-all.sh old $ov)"; return 1; }
    [ "$oldk" = 1 ] && say "$ip: ядро $k — старое, пробую uClibc-сборку"
    hssh "$ip" "$port" "$user" "$auth" "mkdir -p $RDIR" || return 1
    local ok="" note="" tried="" r
    for c in $cands; do
      tried="$tried $c"
      hput "$ip" "$port" "$user" "$auth" "$OUT/$c/minisyn" "$RDIR/minisyn" || { say "$ip: передача не прошла"; return 1; }
      # критерий — подпись программы, а не код возврата: чужой бинарь busybox-шелл
      # попытается исполнить как скрипт и может случайно выйти с rc=0.
      # Настоящий сканер отвечает статистикой "-- sent:..."; без root —
      # диагностикой "raw socket".
      r=$(hssh "$ip" "$port" "$user" "$auth" "chmod +x $RDIR/minisyn; $RDIR/minisyn 127.0.0.1 6379 2 2>&1; echo rc=\$?")
      case $r in
        *"-- sent:"*)   ok=$c; note="тест пройден"; break;;
        *"raw socket"*) ok=$c; note="исполняется, но на хосте нет root/CAP_NET_RAW"; break;;
      esac
    done
    if [ -z "$ok" ]; then
      say "$ip: ни один из($tried) не отвечает как minisyn — arch=$m od='$e', соберите точный: ./build-all.sh $t"
      return 1
    fi
    [ -f targets.txt ] && hput "$ip" "$port" "$user" "$auth" targets.txt "$RDIR/targets.txt"
    say "$ip: ок ($m -> $ok; $note)"
    ;;
  run)
    mkdir -p "$RESULTS"
    if hssh "$ip" "$port" "$user" "$auth" "$RDIR/minisyn $args" >"$RESULTS/$ip.txt" 2>&1; then
      say "$ip: скан завершён -> $RESULTS/$ip.txt"
    else
      say "$ip: запуск не удался (см. $RESULTS/$ip.txt)"
    fi
    ;;
  clean)
    if hssh "$ip" "$port" "$user" "$auth" "rm -rf $RDIR"; then
      say "$ip: вычищено ($RDIR)"
    else
      say "$ip: почистить не удалось"
    fi
    ;;
  esac
}

[ $# -ge 1 ] || die "push | run \"аргументы сканера\" | clean"
mode=$1
args=${2-}
[ "$mode" = run ] && [ -z "$args" ] && die "run требует аргументы сканера в кавычках"
[ -f "$HOSTS" ] || die "нет файла хостов $HOSTS (chmod 600 на него — там секреты)"

n=0
pids=""
while read -r ipport user auth _extra; do
  case $ipport in ''|\#*) continue;; esac
  while [ "$(jobs -rp | wc -l)" -ge "$MAXJ" ]; do sleep 0.15; done
  do_host "$ipport" "$user" "$auth" "$mode" "$args" &
  pids="$pids $!"
  n=$((n+1))
done < "$HOSTS"
fail=0
for p in $pids; do wait "$p" || fail=$((fail+1)); done
say "готово: $n хостов, режим $mode, сбоев: $fail"
[ "$fail" -eq 0 ]
