/* minisyn — сверхлёгкий SYN-сканер портов (Linux, root/CAP_NET_RAW).
 *
 * Один файл, чистый libc: ни pcap, ни фреймворков, ни malloc, ни потоков,
 * ни stdio (вывод через write() с ручным форматированием — это экономит
 * десятки КБ в статическом бинаре). Свои байт-точные структуры IP/TCP-
 * заголовков. Один raw-сокет на приём и передачу.
 *
 * Бюджет ресурсов — замерено НАТИВНО на amd64 (vsp-server, ядро 6.8,
 * 2026-10-11; НЕ в qemu-эмуляции — там меряется сам qemu, а не бинарь:
 * VmData 138М/Threads 2 под qemu-x86_64 — ловушка измерений, задокумент-
 * ирована в отчёте, партия 13):
 *   VmRSS  64 КБ (VmData 68 КБ), 1 поток, стек 132 КБ — при мелком
 *          файле целей; RSS растёт только с числом строк (ленивые .bss)
 *   .bss резервация 63 КБ: tab 4 КБ + ptab 8 КБ + segs 48 КБ (страницы
 *          выделяются под реально занятые строки, не сразу)
 *   куча     0   (malloc не используется)
 *   бинарь 29 920 байт (wc -c; static, cc -Os -s)
 *   CPU  ~1% во время скана: между SYN-select+nanosleep-ожидание
 *
 * Сборка:  cc -Os -static -s -o minisyn minisyn.c
 * Запуск:  sudo ./minisyn <ip|cidr|@файл_целей> [порты] [pps]
 * Порты:   один (80), диапазон (1-1024) или список через запятую, вперемешку
 *          с диапазонами (2379,3306,5432,6379,8000) — до 4096 портов.
 * Умолчание: 2379,3306,5432,6333,6379,8000,9200,11211,27017 и 160 pps.
 * Гвард: диапазон > 2^20 адресов (грубее /12) — только с явным '!' в конце
 *          цели («10.0.0.0/8!»); СУММА целей @файла > 10*2^20 — только с
 *          MINISYN_BIGLIST=1 в окружении. Анти-опечатка: одна строка или
 *          файл целиком не разворачиваются в скан пол-интернета молча.
 * Вывод:   строки "ip порт" для открытых портов (stdout), статистика в stderr.
 * Файл целей: по одному ip/cidr на строку (до 4096 строк), '#' — комментарий;
 *          усечённые/неразобранные строки печатаются в stderr и пропускаются,
 *          не молчат; файл читается ОДИН раз — правки во время скана
 *          не влияют на уже посчитанный и перемешанный список.
 * Рандомизация: порядок пар (хост×порт) — перестановка LCG по всему
 *          сквозному индексу (каждая пара ровно один раз, сид от getrandom);
 *          src-порт каждого SYN — кука от (dst, seq): без глобального
 *          sport, слот не хранит порт, приём сверяет пересчитом.
 *
 * Жёсткий потолок скорости: слот выдаётся не чаще 1/pps секунд, ретрансмиссии
 * вычитаются из того же бюджета — реальный pps никогда не выше заданного.
 * pps ограничен 10000: connect()+getsockname() на каждый исходящий пакет и
 * линейные проходы по таблице слотов не тянут выше — заявленный диапазон
 * параметра равен фактической ёмкости архитектуры.
 * pps=auto: авторегулировка AIMD — темп сам разгоняется на чистых окнах
 * (2 с) и падает вдвое при перегрузке (skip/rxerr/очередь интерфейса);
 * итоговый и текущий темп виден в stats (rate:) и в stderr при каждой
 * подстройке. Граница «шума» = точка, где начинаются измеримые потери.
 * Если CPU «голодал» (nice 19 под нагрузкой) и слоты накопили дефицит —
 * дефицит сбрасывается, «догоняющих» пачек SYN не будет.
 * Не мешаем основному процессу устройства: SCHED_IDLE (где есть) + nice 19,
 * при нехватке памяти ядро убивает нас первыми (oom_score_adj 1000).
 * SYN|ACK -> порт открыт; RST -> закрыт; тишина/ICMP -> "noreply".
 * Каждому SYN своя sequence — ответы сопоставляются по ack-1, таблица
 * «в полёте» 256 слотов (запас на RTT ~1.6 с при 160 pps).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define TABSZ   256        /* слотов в полёте */
#define TMO_MS  1000       /* таймут ответа */
#define RETRIES 1          /* повторов SYN на слот */
#define PTCAP   4096       /* максимум портов в списке через запятую */
/* Ёмкость ИЗМЕРЕНА (alpine/VM x86-64, 2026-10-10, 5 повторов на точку,
 * mean±stdev, метод: 127.0.0.1 закрытые порты — мгновенный RST, слоты
 * рециклятся, темп ограничен только путём отправки):
 *   1000->975±47, 5000->5085±198, 10000->10062±361 (достигается во ВСЕХ
 *   повторах), 20000->7839±167, 30000->9146±122 (систематический недобор
 *   в 2-2.5 раза при любом заявленном >10k; немонотонность 20k<30k —
 *   нагрузка VM: мы nice 19 и уступаем любому чужому процессу).
 * ВАЖНО О ЧЁМ ЗАМЕР: loopback — это потолок CPU/syscall-пути КОДА, а не
 * сетевого интерфейса: реальный NIC с реальной очередью может упереться
 * ниже и по другой причине — её в рантайме ловит tx_busy/AIMD, не эта
 * константа. На целевом встраиваемом железе (mips/m68k) перемерить.
 * Отдельно: на «молчащих» сетях скорость ЗАВЕРШЕНИЯ ограничена таблицей
 * слотов: ~256/1.1c ~= 230 целей/с — pps это темп отправки, не гарантия
 * завершения. */
#define PPS_MAX 10000
#define RANGE_MAX (1u<<20) /* порог анти-опечатки: больше — только с '!' у цели */
#define AGG_MAX (10ull*RANGE_MAX) /* порог на СУММУ целей @файла: снимается
                                      только MINISYN_BIGLIST=1 в окружении */
#define AIMD_WIN_PKTS  2048  /* окно оценки — по ПАКЕТАМ, не по времени:
                                одинаковая статистическая мощность на любом
                                темпе; латентность реакции сама масштабируется
                                темпом (0.2с у потолка, 64с на полу — пол
                                безопасен, спешить некуда), как RTT в TCP */
#define AIMD_FAST_PKTS 256   /* минимальная выборка для решения о СНИЖЕНИИ по
                                свежему сигналу: перегрузка не ждёт полного
                                окна, но и не режется по одному событию */
#define AIMD_MIN_PPS   32    /* пол: 32 < ~230 целей/с ёмкости завершения —
                                на полу в полёте <70 слотов из 256, skip
                                структурно невозможен, пол устойчив */
#define DEFAULT_PORTS "2379,3306,5432,6333,6379,8000,9200,11211,27017"

/* Заголовки своими руками: платформо-независимо и без лишних заголовков. */
struct ip4h { uint8_t vh, tos; uint16_t len, id, frag; uint8_t ttl, proto;
              uint16_t csum; uint32_t src, dst; } __attribute__((packed));
struct tcph { uint16_t sport, dport; uint32_t seq, ack; uint8_t off, flags;
              uint16_t win, csum, urp; } __attribute__((packed));
/* Все ip/порты внутри программы — в host-порядке, htonl/htons только на краях.
 * Раскладка естественная и без паддинга на всех целевых ABI (4+4+4+2+1+1=16):
 * packed не нужен, инвариант проверен ассертом ниже, а не верой в компилятор. */
struct slot { uint32_t dst, seq, sent_ms; uint16_t dport;
              uint8_t tries, used; };
_Static_assert(sizeof(struct slot) == 16, "slot: 4+4+4+2+1+1");

static struct slot tab[TABSZ];              /* 4 КБ в .bss */
static int rs = -1, us = -1, frd = -1;      /* raw, udp, файл целей */
static volatile sig_atomic_t stp;
/* Source-port per-target: КУКА f(dst, seq), не поле слота и не глобаль.
   Слот остаётся 16 байт (ассерт ниже), глобальная переменная исчезает:
   на отправке порт вычисляется, на приёме — дешёвый префильтр по
   диапазону и пересчёт куки при матчинге слота. Ретрансмиссии стабильны
   автоматически: seq слота неизменен до экспайра (инвариант sweep). */
#define SPORT_BASE 30000
#define SPORT_SPAN 20000                    /* как раньше: 30000..49999 */
#define SYN_WIN 64240                       /* SYN-окно Linux (xtate/masscan
                                              дефолт имитации клиента) */
static uint32_t sport_seed;                 /* ent_w[0] в main */
static uint32_t ts_base, ts_ms0;            /* TSval = ts_base + (now-ts_ms0):
                                              случайная база + монотонный мс,
                                              как у живого стека (виден
                                              наружу — важна правдоподобность,
                                              не секретность) */
static uint32_t ipid, seqb;                 /* сидируются в main из get_entropy() */
static uint32_t slot_ns = 6250000;          /* 160 pps по умолч. */
/* Джиттер (постулат 4): строгая периодичность — самый примитивный детект.
   Множитель U[1.0,1.4] к slot_ns — интервал ТОЛЬКО удлиняется: гарантия
   «реальный pps никогда не выше заданного» сохранена; средний темп
   ≈83% от потолка — заявленное остаётся потолком, не средним. */
static uint32_t jitter_st;
/* Decoy (MINISYN_DECOY=1, постулат 4): каждый 8-й тик темпа — SYN на
   ХОСТ ИЗ СПИСКА ЦЕЛЕЙ (тот же домен, что реальный скан — третьи лица
   не затрагиваются никогда) на случайный порт 1..65535, практически
   всегда вне списка портов. СКОУП-ЗАМЕТКА (постулат 5): это доп.
   SYN на КОНТРАКТНЫЙ хост на порт вне списка — включение MINISYN_DECOY
   обязано быть в письменном скоупе прогона, «шум мимо целей» это НЕ.
   Без слота: ответы не матчатся и дренируются. Бюджет делится:
   реальный скан медленнее на ~1/8. */
static int decoy_on, decoy_ctr;
static uint64_t n_tx, n_open, n_cls, n_lost, n_skip, n_rxerr;  /* счётчики:
    n_skip  — попытки, пропущенные из-за полной таблицы слотов (реальный pps
              в этот момент ниже заданного — должно быть видно);
    n_rxerr — ошибки recvfrom кроме EAGAIN/EINTR (ENOBUFS и пр.): потери на
              приёме не бывают невидимыми (тот же принцип, что n_skip) */
static uint64_t next_tx;    /* дедлайн следующей отправки (нс), не счётчик */
/* Авторегулировка темпа (режим pps=auto). Сигналы границы — только
   измеримые: skip (темп выше скорости завершения), rxerr (ядро теряет
   ответы), tx_busy (очередь отправки). noreply сознательно НЕ сигнал:
   тишина цели неотличима от файрвол-дропа. ENOMEM — отдельно (см.
   n_nomem): это не затор, а память хоста — темп тут ни при чём.
   Почему ОДНА реакция (halving) на три разные причины: задача
   контроллера — ограниченный отход при любом дефиците ёмкости,
   независимо от того, где он (приём слотов / буфер ядра / очередь
   передачи); ДИАГНОСТИКА причины — не его работа, она видна оператору
   по счётчикам skip/rxerr/nomem в stats. Состояние (cur_pps, окно)
   живёт на ПРОЦЕСС и переносится между строками @файла: разгон
   происходит один раз за запуск, а не по разу на каждую CIDR-строку. */
static uint32_t cur_pps;    /* текущий темп: slot_ns = 1e9/cur_pps */
static int aimd_on, tx_busy, nomem_warned;
static uint32_t adapts;     /* сколько раз темп менялся */
static uint64_t prev_skip, prev_rxerr;
static uint64_t aimd_base;  /* n_tx на момент прошлого решения (окно в пакетах) */
static uint64_t n_nomem;    /* ENOMEM на sendto: память хоста, не темп —
                               не кормит halving, сообщается отдельно */
static char fbuf[512];                      /* буфер чтения файла целей */
static size_t fpos, flen;
static int ltrunc;                          /* nextline обрезала длинную строку */
/* Агрегат по @файлу: порог RANGE_MAX защищает от опечатки и СУММУ строк —
   десяток честных /16 иначе обходит построчную проверку. '!' на строке
   снимает построчный порог; сумма всё равно проверяется целиком, а её
   планка выше (10*RANGE_MAX) и снимается только MINISYN_BIGLIST=1 в среде:
   сознательный акт оператора, а не текстовый файл. */
static int biglist;
/* Порты: либо список через запятую (ptab, 8 КБ .bss — страницы аллоцируются
 * ядром только под реально занятые элементы), либо непрерывный диапазон
 * plo..phi без памяти вообще (путь для "1-65535"). */
static uint16_t ptab[PTCAP];
static unsigned nptab;
static uint8_t use_list;
static uint16_t plo, phi;

/* ---- перечень целей: массив строк-диапазонов + перестановка индексов ----
 * Файл читается ОДИН раз в segs[] (второго прохода нет — TOCTOU между
 * проходами устранён структурно, а не гардом). LINECAP симметричен PTCAP:
 * «до 4096 портов, до 4096 строк»; 12 Б × 4096 = 48 КБ .bss ленивыми
 * страницами (как ptab: ядро выделяет под реально занятые строки).
 * Переполнение — die без env-снятия: это память, а не политика.
 * cum — глобальный индекс первого адреса строки: бинарный поиск по cum
 * даёт строку по сквозному индексу цели за O(log nsegs). */
#define LINECAP 4096
struct seg { uint32_t lo, hi, cum; };       /* 12 Б без паддинга */
_Static_assert(sizeof(struct seg) == 12, "seg: 4+4+4");
static struct seg segs[LINECAP];
static unsigned nsegs;
static uint64_t seg_total;                  /* сумма адресов всех строк */

/* Границы буферов вывода — арифметикой в ассертах, а не «на глаз»:
 * report: "255.255.255.255 65535\n" = 15 + 1 + 5 + 1 = 22;
 * stats:  7 счётчиков × 20 цифр + rate/eff по ≤10 цифр (метки НЕ здесь) +
 *         54 байт ВСЕХ девяти меток (eff4+rate5+nomem6+rxerr6+skip5+
 *         noreply8+closed7+open5+--sent8) + 8 пробелов + \n = 223.
 * При добавлении поля/счётчика компилятор заставит пересчитать. */
_Static_assert(22 + 1 <= 32, "report: буфер 32, максимум 22+1");
_Static_assert(7 * 20 + 2 * 10 + 54 + 8 + 1 <= 240, "stats: буфер 240, максимум 223");

/* ---- вывод без stdio ---- */

static void uputs(int fd, const char *s) { (void)write(fd, s, strlen(s)); }

static char *udec(uint64_t v, char *e) {    /* пишет десятичную запись влево от e */
    do { *--e = (char)('0' + v % 10); v /= 10; } while (v);
    return e;
}

static char *ustr(const char *s, char *e) {  /* копирует строку влево от e */
    size_t n = strlen(s);
    memcpy(e -= n, s, n);
    return e;
}

static void die(const char *m) {
    uputs(2, "minisyn: "); uputs(2, m); uputs(2, "\n");
    exit(1);
}

static void report(uint32_t dst, uint16_t dp) {   /* "a.b.c.d port\n" */
    char b[32], *e = b + sizeof b;
    *--e = '\n';
    e = udec(dp, e);      *--e = ' ';
    e = udec(dst & 255, e); *--e = '.'; dst >>= 8;
    e = udec(dst & 255, e); *--e = '.'; dst >>= 8;
    e = udec(dst & 255, e); *--e = '.'; dst >>= 8;
    e = udec(dst, e);
    (void)write(1, e, (size_t)(b + sizeof b - e)); /* диагностика: 2.3 эстетика */
}

static uint32_t nowms(void);                 /* объявление до stats(): eff
                                                считается от старта прогона */

static void stats(void) {
    /* границы буфера — _Static_assert выше. rate: — номинал/потолок
       (конфиг или итог AIMD); eff: — ФАКТИЧЕСКИЙ средний темп с учётом
       джиттера и decoy: без него rate: врал бы на те же ~17-21%, на
       которые джиттер замедляет отправку — тот же класс неметрики, что
       skip до партии 1, возвращённый с другой стороны */
    uint32_t eff = 0;
    {
        uint32_t el = nowms() - ts_ms0;      /* ts_ms0 = старт прогона */
        if (el) eff = (uint32_t)((n_tx * 1000ull) / el);
    }
    char b[240], *e = b + sizeof b;
    *--e = '\n';
    e = udec(eff, e);     e = ustr("eff:",    e);  *--e = ' ';
    e = udec(cur_pps, e); e = ustr("rate:",  e);  *--e = ' ';
    e = udec(n_nomem, e); e = ustr("nomem:", e);  *--e = ' ';
    e = udec(n_rxerr, e); e = ustr("rxerr:", e);  *--e = ' ';
    e = udec(n_skip, e); e = ustr("skip:",  e);  *--e = ' ';
    e = udec(n_lost, e); e = ustr("noreply:", e); *--e = ' ';
    e = udec(n_cls,  e); e = ustr("closed:",  e);  *--e = ' ';
    e = udec(n_open, e); e = ustr("open:",    e);  *--e = ' ';
    e = udec(n_tx,   e); e = ustr("-- sent:", e);
    (void)write(2, e, (size_t)(b + sizeof b - e)); /* диагностика: 2.3 */
    /* Семантика skip/rxerr зависит от режима, а поле одно: в fixed это
       нарушение заявленной гарантии (тревога), в auto — штатный триггер
       поиска границы. Легенда печатается, чтобы финальный отчёт читался
       одинаково с контекстом и без. */
    if (aimd_on && (n_skip || n_rxerr))
        uputs(2, "  (auto: skip/rxerr — сигналы поиска границы AIMD, "
                 "не отказ фиксированного темпа)\n");
}

static int usage(void) {
    uputs(2, "minisyn <ip|cidr|@файл> [порты] [pps]\n"
             "  порты: 80 | 1-1024 | 2379,3306,5432,6379,8000 (до 4096, вперемешку с диапазонами)\n"
             "  умолчание: " DEFAULT_PORTS " и 160 pps (1..10000, или auto)\n"
             "  auto: темп сам подстраивается — разгон на чистых окнах, /2 при перегрузке\n"
             "  цель грубее /12 (>1048576 адресов) — только с '!' в конце: 10.0.0.0/8!\n"
             "  сумма целей @файла > 10485760 — только с MINISYN_BIGLIST=1 в среде\n"
             "  файл целей: до 4096 строк, порядок и пары хост×порт перемешиваются\n"
             "  sudo ./minisyn @targets.txt          # умолчальные порты\n"
             "  sudo ./minisyn 192.168.0.0/24 1-1024 320\n");
    return 1;
}

/* ---- время ---- */

/* Время: CLOCK_MONOTONIC есть только в ядрах 2.6+; на 2.4 (старые роутеры)
 * clock_gettime падает с ENOSYS — один раз попробовав, навсегда уходим на
 * gettimeofday. Для темпа 160 pps точности gettimeofday за глаза. */
static int mono_ok = 1;

static uint64_t nowns(void) {
    struct timespec t;
    if (mono_ok && clock_gettime(CLOCK_MONOTONIC, &t) == 0)
        return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
    mono_ok = 0;
    {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        return (uint64_t)tv.tv_sec * 1000000000ull + (uint64_t)tv.tv_usec * 1000ull;
    }
}
static uint32_t nowms(void) { return (uint32_t)(nowns() / 1000000ull); }

/* Четыре независимых слова: sport-кука / seqb / ipid / сид перестановки
   целей — каждое для своей задачи, знание одного не раскрывает другие
   (урок Q3 о связанных секретах). Честное разграничение качества:
   - путь getrandom (3.17+): слова криптографически независимы;
   - fallback (старые ядра): разные смешивания одних время+pid — между
     прогонами меняются все, внутри прогона связаны общим секретом. */
static uint32_t ent_w[4];
static void get_entropy(void) {
#ifdef SYS_getrandom
    if (syscall(SYS_getrandom, ent_w, sizeof ent_w, 0) == (long)sizeof ent_w)
        return;
#endif
    struct timeval tv;
    gettimeofday(&tv, NULL);
    uint32_t t = (uint32_t)tv.tv_sec * 1000003u ^ (uint32_t)tv.tv_usec * 2654435761u;
    uint32_t p = (uint32_t)getpid() * 40503u;
    ent_w[0] = t ^ p;
    ent_w[1] = t * 0x9e3779b9u ^ p * 2246822519u;
    ent_w[2] = t * 0x85ebca6bu ^ p * 3266489917u;
    ent_w[3] = t * 0xc2b2ae35u ^ p * 2722211907u;
}

/* ---- сеть ---- */

/* Контрольная сумма интернета: байтовыми парами, независимо от порядка байтов
 * хоста. s — предзаполненная сумма (псевдозаголовок TCP). Возврат — число,
 * в заголовок кладётся через htons(). */
static uint16_t cksum(const uint8_t *b, size_t n, uint32_t s) {
    while (n > 1) { s += ((uint32_t)b[0] << 8) | b[1]; b += 2; n -= 2; }
    if (n) s += (uint32_t)b[0] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

/* splitmix32-финалайзер: биективный микс без таблиц, для кук и сидов. */
static uint32_t mix32(uint32_t x) {
    x ^= x >> 16; x *= 0x7feb352du;
    x ^= x >> 15; x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

/* Source-port цели: детерминированная кука от (dst, seq) и сида запуска.
   Одну и ту же цель ретрансмиссия бьёт тем же портом (seq неизменен),
   разные цели — независимыми портами из диапазона SPORT_BASE..+SPAN. */
static uint16_t sport_for(uint32_t dst, uint32_t seq) {
    return (uint16_t)(SPORT_BASE +
                      mix32(dst ^ mix32(seq ^ sport_seed)) % SPORT_SPAN);
}

/* Джиттер-довеска к интервалу: 0..0.4×slot_ns (множитель U[1.0,1.4]). */
static uint32_t jitter_extra(void) {
    jitter_st = mix32(jitter_st);
    return (uint32_t)((uint64_t)slot_ns * (jitter_st % 5)) / 10;
}

/* Узнать src-адрес, каким ядро пойдёт к dst: connect() на dgram-сокет
 * ничего не отправляет, но маршрут выбирает. */
static uint32_t srcip(uint32_t dst) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(dst);
    /* EISCONN: на Linux повторный connect() на UDP молча переприцеливает
     * сокет, ошибку дают только BSD-стеки — дешёвая страховка на случай
     * портирования, не мёртвый по замыслу код */
    if (connect(us, (struct sockaddr *)&sa, sizeof sa) == 0 || errno == EISCONN) {
        socklen_t l = sizeof sa;
        if (getsockname(us, (struct sockaddr *)&sa, &l) == 0)
            return ntohl(sa.sin_addr.s_addr);
    }
    return 0;
}

static int send_syn(uint32_t dst, uint16_t dp, uint32_t src, uint32_t seq) {
    /* aligned(4): на строгих камнях (m68k/sparc/sh) невыровненный доступ — SIGBUS.
       60 байт: IP(20) + TCP(20) + опции(20) Linux-профиля. */
    uint8_t p[60] __attribute__((aligned(4)));
    struct ip4h *ip = (struct ip4h *)p;
    struct tcph *t = (struct tcph *)(p + 20);
    uint8_t *o = p + 40;
    memset(p, 0, sizeof p);
    ip->vh = 0x45; ip->len = htons(60); ip->id = htons(ipid++);
    ip->ttl = 64; ip->proto = 6;
    ip->src = htonl(src); ip->dst = htonl(dst);
    ip->csum = htons(cksum(p, 20, 0));
    t->sport = htons(sport_for(dst, seq)); t->dport = htons(dp);
    t->seq = htonl(seq); t->off = 0xA0; t->flags = 0x02;  /* SYN, doff=10 */
    t->win = htons(SYN_WIN);
    /* Опции маскировки (постулат 4): бит-в-бит канонический SYN современного
       Linux — РОВНО 20 байт, без паддинга: MSS 1460, SACKOK, TS (TSval =
       случайная база + монотонный мс, как у живого стека), NOP, WS 7.
       Порядок и размер критичны: фингерпринтеры (p0f/nmap) матчат именно
       байтовый layout — «почти Linux, но на 4 байта длиннее» был бы
       собственной узнаваемой сигнатурой (найдено рецензентом, партия 9). */
    o[0] = 2;  o[1] = 4;  o[2] = 0x05; o[3] = 0xb4;   /* MSS 1460 */
    o[4] = 4;  o[5] = 2;                              /* SACK permitted */
    o[6] = 8;  o[7] = 10;                             /* TS */
    {
        uint32_t ts = ts_base + (nowms() - ts_ms0);   /* монотонный TSval */
        o[8]  = (uint8_t)(ts >> 24); o[9]  = (uint8_t)(ts >> 16);
        o[10] = (uint8_t)(ts >> 8);  o[11] = (uint8_t)ts;
    }
    /* o[12..15] = TSecr 0 (memset выше) */
    o[16] = 1;                                         /* NOP */
    o[17] = 3; o[18] = 3; o[19] = 7;                   /* WS 7 — ровно до 20 */
    t->csum = htons(cksum(p + 20, 40,
                          (src >> 16) + (src & 0xffff) +
                          (dst >> 16) + (dst & 0xffff) + 6 + 40));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(dst);
    ssize_t r = sendto(rs, p, sizeof p, 0, (struct sockaddr *)&sa, sizeof sa);
    if (r != (ssize_t)sizeof p) {
        if (errno == ENOMEM) {
            /* память хоста — НЕ затор очереди: на встраиваемом железе это
               симптом системной проблемы, темп тут ни при чём; отдельный
               счётчик + однократное предупреждение, halving не кормим */
            n_nomem++;
            if (!nomem_warned) {
                nomem_warned = 1;
                uputs(2, "minisyn: ENOMEM на sendto — похоже, дело не в "
                         "темпе, а в памяти хоста (см. nomem: в stats)\n");
            }
        } else if (errno == EAGAIN || errno == EWOULDBLOCK ||
                   errno == ENOBUFS) {
            tx_busy = 1;    /* затор очереди отправки — сигнал AIMD */
        }
        return 0;
    }
    return 1;
}

/* 1 — датаграмма прочитана (даже если отфильтрована), 0 — очередь пуста.
 * Ошибки recvfrom НЕ схлопываются с EAGAIN: EINTR — повторить (сигнал во
 * время системного вызова), прочее (ENOBUFS и т.п.) — счётчик n_rxerr,
 * иначе потеря ответов на приёме была бы невидимой, как skip до правки.
 * Вызывается циклом до 0: один пакет за пробуждение select оставлял
 * backlog, а переполнение SO_RCVBUF — тихую потерю ответов в ядре. */
static int readpkt(void) {
    uint8_t b[96] __attribute__((aligned(4))); /* IP+TCP заголовки с запасом */
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t n;
    do {
        n = recvfrom(rs, b, sizeof b, 0, (struct sockaddr *)&from, &fl);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) n_rxerr++;
        return 0;
    }
    if (n < 40) return 1;
    struct ip4h *ip = (struct ip4h *)b;
    if (ip->proto != 6) return 1;            /* ICMP и пр. игнорируем */
    if (ntohs(ip->frag) & 0x1fff) return 1;  /* не-первый фрагмент: смещение
        ненулевое, TCP-заголовка в нём нет — прочитали бы мусор вместо него */
    unsigned ihl = (ip->vh & 15) * 4;
    if (ihl < 20 || n < (ssize_t)(ihl + 20)) return 1;
    struct tcph *t = (struct tcph *)(b + ihl);
    uint16_t dp = ntohs(t->dport);
    /* порт-кука: дешёвый префильтр по диапазону, точная сверка — внутри
       матчинга слота (порт пересчитывается из (dst,seq) слота) */
    if (dp < SPORT_BASE || dp >= SPORT_BASE + SPORT_SPAN) return 1;
    uint32_t src = ntohl(ip->src), ack = ntohl(t->ack);
    if (!ack) return 1;
    for (unsigned i = 0; i < TABSZ; i++) {
        if (!tab[i].used || tab[i].dst != src || tab[i].seq != ack - 1 ||
            sport_for(tab[i].dst, tab[i].seq) != dp) continue;
        uint8_t f = t->flags;
        if ((f & 0x12) == 0x12) {            /* SYN|ACK — открыт */
            report(src, tab[i].dport);
            n_open++;
            tab[i].used = 0;
        } else if (f & 0x04) {               /* RST — закрыт */
            n_cls++;
            tab[i].used = 0;
        }
        return 1;
    }
    return 1;
}

static void sweep(void) {
    uint32_t now = nowms();
    for (unsigned i = 0; i < TABSZ; i++) {
        if (!tab[i].used || (uint32_t)(now - tab[i].sent_ms) < TMO_MS) continue;
        if (tab[i].tries > RETRIES) { tab[i].used = 0; n_lost++; continue; }
        tab[i].tries++;
        tab[i].sent_ms = now;
        /* seq слота не меняется до экспайра: ответ на первый SYN обязан
         * матчиться тем же ключом (dst, seq) — повтор с новым seq потерял
         * бы результат первой попытки */
        uint32_t s = srcip(tab[i].dst);
        if (s) send_syn(tab[i].dst, tab[i].dport, s, tab[i].seq);
        n_tx++;
        next_tx += slot_ns;                  /* ретрансмиссия из того же бюджета pps */
    }
}

/* Шаг AIMD: чистое окно -> +1/16 темпа (медленный разгон ~x1.06/окно;
   160->10000 ~ 70 окон — инженерный дефолт, полевого тюнинга не было),
   перегрузка -> темп/2. Инварианты: результат всегда в [AIMD_MIN_PPS,
   PPS_MAX]; проверено тестом на всех входах (постулат 2.4). cur обязан
   входить в диапазон — тогда переполнения нет: max 10000+625. */
static uint32_t aimd_step(uint32_t cur, int congested) {
    if (congested)
        return cur / 2 > AIMD_MIN_PPS ? cur / 2 : AIMD_MIN_PPS;
    uint32_t inc = cur / 16;
    if (inc < 16) inc = 16;
    return cur + inc > PPS_MAX ? PPS_MAX : cur + inc;
}

/* Решение принимается по ПАКЕТНЫМ окнам (одинаковая статистическая
   мощность на любом темпе), но свежий сигнал перегрузки не ждёт полного
   окна: достаточно FAST-выборки — снижение быстро, рост терпелив.
   Сигнал — дельты монотонных счётчиков от прошлого решения. */
static void adapt(void) {
    uint64_t sent = n_tx - aimd_base;
    int cong = tx_busy || n_skip != prev_skip || n_rxerr != prev_rxerr;
    if (sent < AIMD_WIN_PKTS && !(cong && sent >= AIMD_FAST_PKTS)) return;
    aimd_base = n_tx;
    prev_skip = n_skip;
    prev_rxerr = n_rxerr;
    tx_busy = 0;
    uint32_t was = cur_pps;
    cur_pps = aimd_step(cur_pps, cong);
    if (cur_pps == was) return;
    slot_ns = 1000000000u / cur_pps;
    adapts++;
    uputs(2, "minisyn: темп ");
    { char t[16], *te = t + sizeof t;
      te = udec(was, te); (void)write(2, te, (size_t)(t + sizeof t - te)); }
    uputs(2, cong ? " -> " : " -> ");
    { char t[16], *te = t + sizeof t;
      te = udec(cur_pps, te); (void)write(2, te, (size_t)(t + sizeof t - te)); }
    uputs(2, cong ? " pps (перегрузка: skip/rxerr/очередь)\n"
                  : " pps (чистое окно)\n");
}

/* Сквозная перестановка пар (хост × порт): LCG по модулю 2^k с
   cycle-walking. Полный период на [0,2^k) гарантирован теоремой
   Hull–Dobell: a≡1 (mod 4), c нечёт — верно для этих констант при ЛЮБОМ
   k (маска не меняет делимость), поэтому (a·x+c) & mask — корректный
   mod-2^k LCG без отдельного доказательства. Пропуск значений >= range
   посещает каждый валидный индекс ровно один раз (тот же приём, что
   re-encryption в blackrock). Перестановка сидируется отдельным словом
   энтропии: порядок целей не связан с кукой порта/seq/ipid. */
static uint32_t perm_state, perm_mask, perm_range; /* range = всего пар */
static uint32_t next_index(void) {
    do perm_state = (perm_state * 1664525u + 1013904223u) & perm_mask;
    while (perm_state >= perm_range);
    return perm_state;
}

/* Строка по глобальному индексу хоста: последний seg с cum <= host.
   Бинарный поиск, O(log nsegs); cum возрастает, seg[0].cum == 0. */
static struct seg *seg_lookup(uint32_t host) {
    unsigned lo = 0, hi = nsegs;
    while (lo + 1 < hi) {
        unsigned m = (lo + hi) / 2;
        if (segs[m].cum <= host) lo = m; else hi = m;
    }
    return &segs[lo];
}

static void scan_all(void) {
    uint32_t npt = use_list ? nptab : (uint32_t)phi - plo + 1;
    uint64_t done = 0;
    while (!stp && done < perm_range) {
        uint64_t now = nowns();
        /* отстали из-за голодания CPU — выравниваемся, без пачки «догоняющих» */
        if (next_tx + slot_ns < now) next_tx = now;
        if (now < next_tx) {                 /* ждём слот, попутно читаем ответы */
            uint64_t d = next_tx - now;
            struct timeval tv = { (time_t)(d / 1000000000ull),
                                 (suseconds_t)((d % 1000000000ull) / 1000ull) };
            fd_set r;
            FD_ZERO(&r); FD_SET(rs, &r);
            if (select(rs + 1, &r, NULL, NULL, &tv) > 0)
                while (readpkt()) {}         /* дренаж всего backlog'а за пробуждение */
            sweep();
            if (aimd_on) adapt();            /* окно само ограничивает частоту */
            continue;
        }
        next_tx += slot_ns + jitter_extra();  /* U[1.0,1.4]×: потолок pps
            не превышается, строгая периодичность снята */
        if (decoy_on && ++decoy_ctr >= 8) {
            /* Тик темпа уходит на decoy: хост ИЗ списка целей (dh по
               модулю seg_total — только контрактные хосты) + случайный
               порт вне списка портов; индекс перестановки НЕ потребляется
               — реальный скан продолжится с того же места, но на ~1/8
               медленнее. Осознанная семантика бюджета: decoy инкрементирует
               n_tx и тем самым ПОЛНОЦЕННО занимает пакет AIMD-окна
               (sent = n_tx - aimd_base) — окно в пакетах, а не в «полезных».
               Слота tab[] нет: ни ретрансмиссий, ни ожидания — ответы
               не матчатся и дренируются. Скоуп: см. заметку у decoy_on. */
            decoy_ctr = 0;
            uint32_t dh = mix32((uint32_t)n_tx ^ jitter_st) % (uint32_t)seg_total;
            struct seg *ds = seg_lookup(dh);
            uint32_t dip = ds->lo + (dh - ds->cum);
            uint16_t dport = (uint16_t)(1 + mix32(dh ^ (uint32_t)n_tx) % 65535);
            uint32_t dsrc = srcip(dip);
            if (dsrc) (void)send_syn(dip, dport, dsrc, seqb++);
            n_tx++;
            continue;
        }
        int i;
        for (i = 0; i < (int)TABSZ && tab[i].used; i++) {}
        if (i == (int)TABSZ) { n_skip++; continue; }  /* нет слота: цель не двигаем,
            но попытка из бюджета pps потрачена впустую — считаем, это видно */
        uint32_t idx = next_index();
        uint32_t host = idx / npt;           /* разложение пары: хост × порт */
        struct seg *s = seg_lookup(host);
        uint32_t ip = s->lo + (host - s->cum);
        uint16_t p = use_list ? ptab[idx % npt] : (uint16_t)(plo + idx % npt);
        uint32_t src = srcip(ip);
        uint32_t sq = seqb++;
        if (src && send_syn(ip, p, src, sq)) {
            tab[i].dst = ip; tab[i].dport = p; tab[i].seq = sq;
            tab[i].sent_ms = nowms(); tab[i].tries = 0; tab[i].used = 1;
            n_tx++;
        } else {
            n_lost++;                        /* нет маршрута/ошибка отправки */
        }
        done++;
    }
}

static void drain(void) {
    uint32_t till = nowms() + TMO_MS * (RETRIES + 1) + 200;
    for (;;) {
        unsigned used = 0;
        for (unsigned i = 0; i < TABSZ; i++) used += tab[i].used;
        if (!used || stp || (int32_t)(nowms() - till) > 0) return;
        fd_set r;
        FD_ZERO(&r); FD_SET(rs, &r);
        struct timeval tv = { 0, 100000 };
        if (select(rs + 1, &r, NULL, NULL, &tv) > 0)
            while (readpkt()) {}
        sweep();
    }
}

/* ---- разбор аргументов ---- */

/* atoi не отличает 0 от не-числа: "/abc" тихо превращался в /0 — весь IPv4.
 * Все числа из аргументов идут через pnum: отказ вместо тихого нуля.
 * Верх 2^31-1 покрывает все допустимые значения (порт/префикс/pps). */
static int pnum(const char *s, unsigned *out) {
    char *e;
    long v = strtol(s, &e, 10);
    if (e == s || *e || v < 0 || v > 0x7fffffff) return 0;
    *out = (unsigned)v;
    return 1;
}

/* "80" | "1-1024" -> x..y (мутирует s по '-'); 0 — не число или вне портов. */
static int prange(char *s, unsigned *x, unsigned *y) {
    char *d = strchr(s, '-');
    if (d) *d = 0;
    if (!pnum(s, x) || !*x || *x > 65535) return 0;
    if (!d) { *y = *x; return 1; }
    if (!pnum(d + 1, y) || *y < *x || *y > 65535) return 0;
    return 1;
}

static int parse_tg(char *s, uint32_t *lo, uint32_t *hi) {
    int force = 0;
    size_t L = strlen(s);
    if (L && s[L - 1] == '!') { s[L - 1] = 0; force = 1; }  /* явное подтверждение */
    char *sl = strchr(s, '/');
    uint32_t m = 0xffffffffu;
    if (sl) {
        unsigned p;
        *sl = 0;
        if (!pnum(sl + 1, &p) || p > 32) return 0;
        m = p ? (0xffffffffu << (32 - p)) : 0;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return 0;
    uint32_t h = ntohl(a.s_addr);
    *lo = h & m;
    *hi = h | ~m;
    /* анти-опечатка: огромный диапазон без '!' отклоняется, а не сканируется
     * (паттерн xtate: >1 млрд адресов — только с явным подтверждением) */
    if (!force && (uint64_t)(*hi - *lo) + 1 > RANGE_MAX) return 0;
    return 1;
}

/* Порты собираются в три приёма без malloc (осознанная сложность, 2.5):
 * 1) append O(1) на значение; 2) in-place heapsort O(n log n) — худший
 * случай вида "4096-1" больше не квадратичен; 3) дедуп одним проходом по
 * отсортированному. Лимит PTCAP считается до дедупа — дубликаты тоже
 * занимают место, парсинг сверхлимитного списка честно отклоняется. */
static void pdown(uint16_t *a, unsigned n, unsigned i) {
    for (;;) {
        unsigned l = 2 * i + 1, m = i;
        if (l < n && a[l] > a[m]) m = l;
        if (l + 1 < n && a[l + 1] > a[m]) m = l + 1;
        if (m == i) return;
        uint16_t t = a[i]; a[i] = a[m]; a[m] = t;
        i = m;
    }
}
static void psort_dedup(void) {
    for (unsigned i = nptab / 2; i-- > 0;) pdown(ptab, nptab, i);
    for (unsigned e = nptab; e-- > 1;) {
        uint16_t t = ptab[e]; ptab[e] = ptab[0]; ptab[0] = t;
        pdown(ptab, e, 0);
    }
    unsigned w = 0;
    for (unsigned i = 0; i < nptab; i++)
        if (!w || ptab[i] != ptab[w - 1]) ptab[w++] = ptab[i];
    nptab = w;
}

/* "80" | "1-1024" | "2379,3306,5432-5440,6379" — список или диапазон. */
static int parse_ports(char *s) {
    unsigned x, y;
    if (!strchr(s, ',')) {                   /* одиночный элемент — диапазон */
        if (!prange(s, &x, &y)) return 0;
        plo = (uint16_t)x; phi = (uint16_t)y; use_list = 0;
        return 1;
    }
    use_list = 1;
    nptab = 0;
    int last_ok = 0;
    while (*s) {
        char *c = strchr(s, ',');
        if (c) *c = 0;
        if (!prange(s, &x, &y)) return 0;
        for (unsigned q = x; q <= y; q++) {
            if (nptab >= PTCAP) return 0;
            ptab[nptab++] = (uint16_t)q;     /* append; сортировка ниже */
        }
        if (!c) { last_ok = 1; break; }      /* нормальный конец списка */
        s = c + 1;
    }
    if (!last_ok) return 0;                  /* хвостовая запятая и т.п. */
    psort_dedup();
    return nptab > 0;
}

/* ---- построчное чтение файла целей без stdio ---- */

static int nextline(char *dst, size_t cap) {
    size_t n = 0;
    ltrunc = 0;
    for (;;) {
        if (fpos == flen) {
            ssize_t r = read(frd, fbuf, sizeof fbuf);
            fpos = flen = 0;
            if (r <= 0) { dst[n] = 0; return n > 0 || ltrunc; }
            flen = (size_t)r;
        }
        char c = fbuf[fpos++];
        if (c == '\n') { dst[n] = 0; return 1; }
        if (n + 1 < cap) dst[n++] = c;
        else ltrunc = 1;                     /* дальше строки — тихий drop;
            факт обрезки возвращается флагом и репортится вызывающим */
    }
}

static void onsig(int s) { (void)s; stp = 1; }

/* Подготовка строки файла целей: обрезка пробелов, '#'-комментарии.
   NULL — строка не является целью (пустая/комментарий). */
static char *line_target(char *ln) {
    char *e = ln + strlen(ln);
    while (e > ln && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = 0;
    char *b = ln;
    while (*b == ' ' || *b == '\t') b++;
    if (!*b || *b == '#') return 0;
    return b;
}

/* Загрузка целей ОДНИМ проходом в segs[]: второго чтения файла нет —
   TOCTOU «посчитали-подменили-просканировали» устранён структурно
   (прежний fstat-гвард между проходами удалён как мёртвый код).
   Инвариант: seg_total — ТОЧНАЯ сумма того, что будет сканировано:
   усечённые и неразобранные строки отвергаются здесь же, с диагностикой,
   и в скан не попадают. */
static void file_load(void) {
    char ln[64];
    uint32_t lo, hi;
    nsegs = 0;
    seg_total = 0;
    while (nextline(ln, sizeof ln)) {
        if (ltrunc) {
            /* усечённая строка = испорченный ввод: отказ ЦЕЛИКОМ — скан
               обрезанного префикса нарушил бы точность seg_total */
            ltrunc = 0;
            uputs(2, "строка длиннее 63 символов — пропущена целиком "
                     "(обрезанные данные не сканируем): ");
            uputs(2, ln);
            uputs(2, "...\n");
            continue;
        }
        char *b = line_target(ln);
        if (!b) continue;
        if (parse_tg(b, &lo, &hi)) {
            if (nsegs >= LINECAP)
                die("файл целей: больше 4096 строк — разбей на прогоны");
            if (seg_total >= (1ull << 32))
                die("файл целей: суммарно >= 2^32 адресов — разбей прогон");
            segs[nsegs].lo = lo;
            segs[nsegs].hi = hi;
            segs[nsegs].cum = (uint32_t)seg_total;
            nsegs++;
            seg_total += (uint64_t)(hi - lo) + 1;
        } else {
            uputs(2, "цель пропущена: ");
            uputs(2, ln);
            uputs(2, "\n");
        }
    }
    if (!nsegs) die("файл целей: ни одной валидной строки");
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 4) return usage();
    if (argc >= 3) {
        if (!parse_ports(argv[2])) return usage();
    } else {
        char pd[] = DEFAULT_PORTS;    /* копия на стек: parse_ports режет строку */
        if (!parse_ports(pd)) die("внутренняя: DEFAULT_PORTS");  /* литерал, но
            отказ парсера не должен быть тихим даже здесь */
    }
    unsigned pps = 160;
    if (argc >= 4) {
        if (!strcmp(argv[3], "auto") || !strcmp(argv[3], "a")) {
            aimd_on = 1;    /* старт консервативно, потолок — PPS_MAX;
                               число вместо auto остаётся ТОЧНЫМ темпом (2.5) */
        } else if (!pnum(argv[3], &pps)) {
            die("pps: ожидается число или auto");
        } else if (!pps || pps > PPS_MAX) {
            die("pps: 1..10000");
        }
    }
    cur_pps = pps;
    slot_ns = 1000000000u / cur_pps;
    aimd_base = n_tx;    /* окно пакетов начинается с нуля отправленных */

    /* Не мешаем основному процессу устройства: фоновый приоритет — SCHED_IDLE
     * (ядро 2.6.23+, не вышло — не страшно) и nice 19 в любом случае; при OOM
     * добровольно идём под нож первыми, чтобы не пострадала работа устройства. */
#ifdef SCHED_IDLE
    {
        struct sched_param sparam;
        memset(&sparam, 0, sizeof sparam);
        sched_setscheduler(0, SCHED_IDLE, &sparam);   /* отказ не критичен */
    }
#endif
    setpriority(PRIO_PROCESS, 0, 19);
    {
        int oom = open("/proc/self/oom_score_adj", O_WRONLY);
        if (oom >= 0) {
            (void)write(oom, "1000", 4);     /* нет файла/не пишется — старое ядро, ок */
            close(oom);
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = onsig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    rs = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (rs < 0) die("raw socket: нужен root/CAP_NET_RAW и ядро Linux");
    /* Неблокирующий приём: цикл дренажа readpkt() читает до EAGAIN. При
     * тихом отказе fcntl recvfrom завис бы внутри цикла — это корректность,
     * поэтому отказ фатален. */
    if (fcntl(rs, F_SETFL, O_NONBLOCK) < 0) die("fcntl O_NONBLOCK");
    int one = 1;
    /* IP_HDRINCL — корректность, не удобство: при тихом отказе ядро допишет
     * свой IP-заголовок поверх нашего, и каждый пакет молча повреждается. */
    if (setsockopt(rs, IPPROTO_IP, IP_HDRINCL, &one, sizeof one) < 0)
        die("IP_HDRINCL: без него пакеты повреждаются");
    int rb = 32768;                          /* не даём ядру раздуть буфер.
        Тихий отказ — лишь размер буфера: эстетика, проверка не нужна.
        Переполнение буфера = потеря ответов в ядре; per-socket счётчика
        drop нет (только sock_diag), компенсируем дренажем до EAGAIN —
        при 160 pps запас 32 КБ = >200 пакетов ожидания. */
    setsockopt(rs, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb);
    us = socket(AF_INET, SOCK_DGRAM, 0);
    if (us < 0) die("udp socket");

    get_entropy();
    /* четыре независимых слова: кука sport-порта / seqb / ipid / сид
       перестановки целей (см. get_entropy и sport_for) */
    sport_seed = ent_w[0];
    seqb = ent_w[1];
    ipid = (uint16_t)(ent_w[2] >> 16);
    jitter_st = mix32(ent_w[3] ^ 0x6a09e667u);  /* джиттер от сида
       перестановки: оба — только «внешний шум», секретности не требуют */
    ts_base = mix32(ent_w[2] ^ 0x5deece66u);    /* TSval виден наружу:
       нужна правдоподобность (случайная база), не секретность */
    ts_ms0 = nowms();
    decoy_on = getenv("MINISYN_DECOY") != NULL;
    next_tx = nowns();

    if (argv[1][0] == '@') {
        frd = open(argv[1] + 1, O_RDONLY);
        if (frd < 0) die("не открывается файл целей");
        /* большой легитимный список — сознательный акт через окружение,
           не тихая опечатка (постулат 5: скоуп подтверждается явно) */
        biglist = getenv("MINISYN_BIGLIST") != NULL;
        file_load();                          /* один проход: segs + seg_total */
        close(frd);
        if (!biglist && seg_total > AGG_MAX) {
            uputs(2, "minisyn: сумма целей файла ");
            { char t[24], *te = t + sizeof t;
              te = udec(seg_total, te);
              (void)write(2, te, (size_t)(t + sizeof t - te)); }
            uputs(2, " > AGG_MAX: продолжить можно только с "
                     "MINISYN_BIGLIST=1 в окружении — это защита от "
                     "опечатки, а не лимит инструмента\n");
            exit(1);
        }
    } else {
        uint32_t lo, hi;
        if (!parse_tg(argv[1], &lo, &hi)) return usage();
        segs[0].lo = lo; segs[0].hi = hi; segs[0].cum = 0;
        nsegs = 1;
        seg_total = (uint64_t)(hi - lo) + 1;
    }
    /* Домен перестановки — все пары (хост × порт): каждый (ip, port)
       будет посещён ровно один раз, в порядке, сидированном ent_w[3].
       2^32 — потолок uint32-индекса: больше — разбить прогон. */
    {
        uint64_t pairs = seg_total *
                         (use_list ? nptab : (uint64_t)phi - plo + 1);
        if (pairs >= (1ull << 32))
            die("целей×портов >= 2^32 — разбей прогон");
        perm_range = (uint32_t)pairs;
        perm_mask = 0;
        while ((uint64_t)perm_mask + 1 < pairs) perm_mask = perm_mask * 2 + 1;
        perm_state = mix32(ent_w[3]);
    }
    scan_all();
    drain();
    stats();
    return 0;
}
