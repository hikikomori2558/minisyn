# minisyn

## Проверка доступности TCP-портов в Linux

Для диагностики сети на устройствах с ограниченной памятью я написал компактную утилиту на C. Она выводит IP-адрес и номер каждого открытого порта отдельной строкой. Такой вывод удобно сохранить или передать другому инструменту. Для x86, ARM и MIPS предусмотрена кросс-компиляция. В тестах есть 44 проверки, включая обработку ошибочных адресов и диапазонов портов.

[Проверки входных данных](https://github.com/hikikomori2558/minisyn/blob/e1ce47e3a4e1d71c22021cd2f30047f545b9a786/tests/test_parse.c#L25) · [Цели сборки](https://github.com/hikikomori2558/minisyn/blob/e1ce47e3a4e1d71c22021cd2f30047f545b9a786/build-all.sh#L39)

A stealth-leaning, stateless TCP SYN port scanner in **a single ~1000-line pure C file**.
No malloc, no stdio, no threads, no libpcap — one raw socket, hand-rolled headers,
zero heap. Built to be cross-compiled to anything with a libc: from modern servers
to 20-year-old MIPS routers running uClibc kernels.

```
sudo ./minisyn <ip|cidr|@targets-file> [ports] [pps|auto]
```

## Why it exists

Most scanners are written for powerful hosts and treat stealth as an afterthought.
minisyn inverts that: it is designed to run **on the target network itself** — as a
background guest on low-power devices — and to leave as few traces as possible:
not in the CPU scheduler, not in memory accounting, not in the packet profile,
not in the periodicity of its traffic.

## Engineering highlights

- **Stateless by construction.** Every SYN carries a cookie derived from
  `(dst, seq, seed)` — responses are matched by a single comparison against
  a 256-slot in-flight table; the table holds *only* an O(1) progress marker,
  never a connection database.
- **Full-coverage permutation instead of a shuffle array.** Targets are visited
  in a randomized order produced by a mod-2^k LCG with cycle-walking over the
  *combined (host × port) index space* — every pair is visited exactly once,
  with zero heap (the period is guaranteed by the Hull–Dobell theorem; the
  bijectivity is covered by a dedicated unit test).
- **Per-target source ports without state.** The source port is itself a cookie
  `f(dst, seq)` — no global sport, no port field in the slot; replies are matched
  by recomputing the cookie. Retransmissions stay consistent for free.
- **Alive-looking packet profile, byte-for-byte.** SYNs carry the canonical
  Linux option layout (MSS 1460, SACK-permitted, TS with a plausible monotone
  TSval, NOP, WS 7 — exactly 20 bytes, no padding) and window 64240. Verified
  against tcpdump and against a Suricata 7 sensor (see below).
- **AIMD auto rate control** (`pps=auto`): window-based slow ramp-up on clean
  intervals, halving on measurable overload signals (slot exhaustion, kernel
  receive drops, interface queue congestion). ICMP-style unreachability and
  target silence are deliberately *not* triggers — target silence is
  indistinguishable from firewall drops.
- **Jitter that can only slow down.** Inter-packet delay is multiplied by
  U[1.0, 1.4]: strict periodicity is destroyed while the "never faster than
  the configured rate" guarantee is preserved.
- **Optional decoys** (`MINISYN_DECOY=1`): every 8th rate slot sends a SYN to a
  target-list *host* on a random non-scanned port, breaking the "exactly N
  ports per host" netflow signature. Scope-aware: hosts come from the target
  list only — third parties are never touched.
- **Honest telemetry.** `stats` distinguishes configured rate (`rate:`) from
  achieved rate (`eff:`), skipped attempts (`skip:`), kernel receive errors
  (`rxerr:`), and out-of-memory signals (`nomem:`) — nothing degrades silently.

## Cross-compilation: 23 targets, one file

`build-all.sh` downloads pinned (SHA-256, TOFU-verified) toolchains and builds
the same file for:

| libc | targets |
|---|---|
| musl (15) | x86_64, i486, i686, aarch64, armv5/v6/v7, mips {be,le}×{hard,soft}-float, powerpc, m68k, sh4 {be,le}, riscv64 |
| uClibc (8, for 2.4/early-2.6 kernels) | i386, armv5, armebv7, mips32 {be,le}, ppc-440fp, sh-sh4, m68k |

Every artifact is verified (`file`: static + expected architecture + SHA-256)
before the build counts as a success. Cross-compilation was validated against
uClibc down to Linux 2.4-era toolchains (with graceful fallbacks for kernels
without `CLOCK_MONOTONIC` or `getrandom`).

## Testing

- **44 invariant tests** (`tests/test_parse.c`): argument parsing (garbage never
  silently becomes `/0`), range guards, port-list heap-sort dedup, LCG
  bijectivity over several ranges, source-port cookie distribution, AIMD state
  machine invariants over the full [32, 10000] input space.
- **Live matrix** (`verify.sh`): Alpine static build, functional scan against
  real listeners, scheduler-politeness assertions (nice 19 / oom_score_adj 1000),
  rate-timing check, cross-toolchain rebuild, qemu-user execution of foreign
  architectures.
- **IDS verification**: a three-phase experiment against Suricata 7 — see
  [docs/IDS-VALIDATION.md](docs/IDS-VALIDATION.md). Summary: a bare
  `window=1024` scanner-style SYN is caught by a single packet signature on
  *every* packet; minisyn's Linux-profile packets are missed by the packet
  signature entirely; at low rates (default 160 pps, or `auto` converged) the
  behavioral threshold is not crossed at all.

## Design notes

[docs/DECISIONS.md](docs/DECISIONS.md) — a first-person account of every
non-obvious decision made during development: why cookies instead of a slot
field, why an LCG instead of a shuffle array, why AIMD ignores target silence,
why the packet profile had to be rewritten once, and which of my own bugs were
caught by tests before they could ship.

## License

MIT — see [LICENSE](LICENSE).
