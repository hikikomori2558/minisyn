#!/usr/bin/env bash
# verify.sh — полный прогон проверок после правок «вежливого дочернего процесса»
# (SCHED_IDLE / nice 19 / oom_score_adj 1000 / запрет «догоняющих» пачек SYN).
# Нужен запущенный Docker. Запуск из папки проекта: ./verify.sh
set -euo pipefail
cd "$(dirname "$0")"

cleanup() {
  docker rm -f v_tost v_386 >/dev/null 2>&1 || true
  docker network rm vnet >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "===== 0. Pre-flight: TUN-перехватчик внешнего пути (партия 11) ====="
# Если локальный VPN в TUN-режиме терминирует TCP (v2RayTun и подобные),
# ЛЮБОЙ не-loopback результат с этого хоста фиктивен ("всё открыто").
# Мёртвый IANA-адрес не может ответить никогда — успех = стоп.
if nc -z -w 3 240.0.0.1 81 2>/dev/null; then
  echo "ОТКАЗ: TCP до 240.0.0.1 УСПЕШЕН — на пути активный перехватчик (TUN-прокси)."
  echo "Внешние проверки из этого окружения недостоверны: выключите TUN-режим VPN"
  echo "или выполняйте внешний контур с vsp-server. Прерываю ДО любых прогонов."
  exit 1
fi
echo "мёртвый-IP молчит — внешний путь честный"

echo "===== 1. Локальная компиляция (macOS: блок SCHED_IDLE сам отключится) ====="
cc -Wall -Wextra -Wpedantic -Os -o /tmp/minisyn_loc minisyn.c
echo "чисто"

echo "===== 1b. Юнит-тесты инвариантов (постулат 2.4: парсеры, heapsort-dedup, гвард) ====="
cc -Wall -Wextra -Wpedantic -Os -o /tmp/minisyn_tests tests/test_parse.c
/tmp/minisyn_tests

echo "===== 2. Alpine: static-сборка, функция, nice/oom, темп ====="
docker run --rm -v "$PWD":/w -w /w alpine sh -c '
  apk add -q gcc musl-dev netcat-openbsd >/dev/null 2>&1
  cc -Os -static -no-pie -s -Wall -Wextra -o /tmp/m minisyn.c || exit 1
  echo "-- функциональный тест (nc на 6379, ждём open) --"
  nc -l -p 6379 </dev/null >/dev/null 2>&1 &
  sleep 0.3
  /tmp/m 127.0.0.1 6379,8000 300
  echo "-- nice и oom_score_adj во время скана --"
  /tmp/m 127.0.0.1 1-60000 2000 >/dev/null 2>&1 &
  P=$!; sleep 0.5
  N=$(awk "{print \$19}" /proc/$P/stat)
  O=$(cat /proc/$P/oom_score_adj 2>/dev/null || echo нет)
  echo "nice=$N (ожидание 19), oom_score_adj=$O (ожидание 1000)"
  kill $P 2>/dev/null || true
  [ "$N" = 19 ] && [ "$O" = 1000 ] || { echo "ФЕЙЛ nice/oom"; exit 1; }
  echo "-- темп: 320 SYN при 160 pps => ~2.0 c --"
  S=$(date +%s%N); /tmp/m 127.0.0.1 1-320 160 >/dev/null 2>&1; E=$(date +%s%N)
  echo "заняло $(( (E - S) / 1000000 )) мс"
'

echo "===== 3. Пересборка всех бинарей (amd64-контейнер: тулчейны под x86_64-хост) ====="
docker run --rm --platform linux/amd64 -v "$PWD":/w -w /w debian:stable-slim bash -c '
  apt-get update -qq >/dev/null && apt-get install -y -qq curl xz-utils qemu-user-static netcat-openbsd file >/dev/null 2>&1
  TC=/tmp/tc ./build-all.sh x86_64-linux-musl arm-linux-musleabi mips-linux-musl m68k-linux-musl aarch64-linux-musl
  TC=/tmp/tc ./build-all.sh old mips32 x86-i686
  echo "-- контроль m68k big-endian под qemu (nc на 6379) --"
  nc -l -p 6379 </dev/null >/dev/null 2>&1 &
  sleep 0.3
  qemu-m68k-static ./out/m68k-linux-musl/minisyn 127.0.0.1 6379,8000 300
'

echo "===== 4. deploy.sh end-to-end: alpine(aarch64) + настоящий i386-девайс ====="
docker network create vnet >/dev/null 2>&1 || true
docker run -d --name v_tost --net vnet alpine sh -c '
  apk add -q openssh netcat-openbsd
  ssh-keygen -A
  echo root:pw456 | chpasswd
  printf "PermitRootLogin yes\nPasswordAuthentication yes\n" >> /etc/ssh/sshd_config
  exec /usr/sbin/sshd -D -e' >/dev/null
docker run -d --name v_386 --net vnet --platform linux/i386 debian:stable-slim sleep infinity >/dev/null
docker exec v_386 bash -c '
  apt-get update -qq >/dev/null 2>&1
  apt-get install -y -qq openssh-server netcat-openbsd >/dev/null 2>&1
  echo root:pw789 | chpasswd
  sed -i "s/#PermitRootLogin.*/PermitRootLogin yes/" /etc/ssh/sshd_config
  mkdir -p /run/sshd
  /usr/sbin/sshd
  nc -l -p 6379 </dev/null >/dev/null 2>&1 &
  exit 0' >/dev/null
sleep 1
T1=$(docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" v_tost)
T2=$(docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" v_386)
docker run --rm --net vnet -e T1="$T1" -e T2="$T2" -v "$PWD":/w -w /w debian:stable-slim bash -c '
  apt-get update -qq >/dev/null && apt-get install -y -qq sshpass >/dev/null 2>&1
  printf "%s root pw456\n%s root pw789\n" "$T1" "$T2" > hosts.txt
  ./deploy.sh push
  echo "-- что легло на i386 (ожидание x86-i686-uclibc) --"
  sshpass -p pw789 ssh -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR root@$T2 \
    "md5sum /tmp/minisyn/minisyn | cut -d\" \" -f1"
  md5sum out/x86-i686-uclibc/minisyn | cut -d" " -f1
  echo "-- nice на i386 во время удалённого скана --"
  sshpass -p pw789 ssh -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR root@$T2 \
    "/tmp/minisyn/minisyn 127.0.0.1 1-60000 3000 >/dev/null 2>&1 & sleep 0.5; P=\$!; awk \"{print \\\"nice=\\\", \\$19}\" /proc/\$P/stat; cat /proc/\$P/oom_score_adj; kill \$P" || true
  ./deploy.sh run "127.0.0.1 6379,8000 300"
  cat results/"$T2".txt
  ./deploy.sh clean
  rm -f hosts.txt deploy.log
  rm -rf results
'

echo ""
echo "===== ВСЁ ПРОШЛО ====="
