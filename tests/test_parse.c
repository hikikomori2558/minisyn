/* test_parse.c — юнит-тесты инвариантов minisyn без сокетов и сети.
 *
 * Постулат 2.4: самописная математика (здесь — heapsort+dedup и парсеры
 * с гвардом RANGE_MAX) считается готовой только с тестом заявленного
 * инварианта, до попадания в прод-путь. Тест живёт вне поставляемого
 * бинаря, поэтому stdio здесь допустим (постулат 1.1 — о minisyn.c).
 *
 * Сборка/запуск:  cc -Wall -Wextra -Os -o /tmp/t tests/test_parse.c && /tmp/t
 * Подключается сам minisyn.c (все функции static): main переименован,
 * сетевые пути в тестах не вызываются.
 */
#define main minisyn_main
#include "../minisyn.c"
#undef main

#include <stdio.h>

static int fails;
#define CHECK(cond, name) do { \
    if (cond) printf("ok    %s\n", name); \
    else { printf("FAIL  %s  (%s:%d)\n", name, __FILE__, __LINE__); fails++; } \
} while (0)

int main(void) {
    unsigned v;

    /* pnum: отказ вместо тихого нуля (инвариант: мусор никогда не даёт 0) */
    CHECK(pnum("0", &v) && v == 0, "pnum 0 валиден");
    CHECK(pnum("42", &v) && v == 42, "pnum 42");
    CHECK(!pnum("", &v), "pnum пусто");
    CHECK(!pnum("abc", &v), "pnum мусор");
    CHECK(!pnum("12x", &v), "pnum хвост");
    CHECK(!pnum("-5", &v), "pnum отрицательное");
    CHECK(!pnum("3000000000", &v), "pnum сверх 2^31-1");
    CHECK(pnum("10000", &v) && v == 10000, "pnum потолок pps");

    /* prange: "80" | "1-1024" */
    {
        unsigned x, y;
        CHECK(prange((char[]){"80"}, &x, &y) && x == 80 && y == 80,
              "prange один порт");
        CHECK(prange((char[]){"1-1024"}, &x, &y) && x == 1 && y == 1024,
              "prange диапазон");
        CHECK(!prange((char[]){"80-"}, &x, &y), "prange пустой хвост");
        CHECK(!prange((char[]){"-1024"}, &x, &y), "prange пустая голова");
        CHECK(!prange((char[]){"70000"}, &x, &y), "prange порт >65535");
        CHECK(!prange((char[]){"0"}, &x, &y), "prange нулевой порт");
        CHECK(!prange((char[]){"5-3"}, &x, &y), "prange y<x");
    }

    /* parse_tg: граница RANGE_MAX, '!', мусорный префикс */
    {
        uint32_t lo, hi;
        CHECK(parse_tg((char[]){"192.168.0.0/24"}, &lo, &hi) &&
              lo == 0xc0a80000u && hi == 0xc0a800ffu, "parse_tg /24");
        CHECK(parse_tg((char[]){"10.0.0.5"}, &lo, &hi) &&
              lo == hi && lo == 0x0a000005u, "parse_tg одиночный хост");
        CHECK(parse_tg((char[]){"0.0.0.0/12"}, &lo, &hi) &&
              hi - lo + 1 == RANGE_MAX, "parse_tg /12 ровно на пороге — можно");
        CHECK(!parse_tg((char[]){"0.0.0.0/11"}, &lo, &hi),
              "parse_tg /11 без '!' — отказ");
        CHECK(parse_tg((char[]){"0.0.0.0/0!"}, &lo, &hi) &&
              lo == 0 && hi == 0xffffffffu,
              "parse_tg /0! — весь IPv4 только явным согласием");
        CHECK(!parse_tg((char[]){"1.2.3.4/abc"}, &lo, &hi),
              "parse_tg /abc — отказ, а не тихий /0");
        CHECK(!parse_tg((char[]){"1.2.3.4/33"}, &lo, &hi), "parse_tg /33");
        CHECK(!parse_tg((char[]){"999.1.1.1"}, &lo, &hi), "parse_tg не-IP");
    }

    /* psort_dedup: инвариант строго возрастания без дублей */
    {
        unsigned i, ok;
        /* худший случай старой O(n²)-вставки: строго убывающий набор */
        nptab = 0;
        for (i = 0; i < PTCAP; i++) ptab[nptab++] = (uint16_t)(PTCAP - 1 - i);
        psort_dedup();
        ok = nptab == PTCAP;
        for (i = 1; ok && i < nptab; i++) ok = ptab[i - 1] < ptab[i];
        CHECK(ok, "psort_dedup: убывающие 4096 -> строго возрастают");

        /* плотные дубликаты: 1000 значений в 0..49 -> ровно 0..49 */
        uint32_t st = 12345;
        nptab = 0;
        for (i = 0; i < 1000; i++) {
            st = st * 1664525u + 1013904223u;
            ptab[nptab++] = (uint16_t)(st % 50);
        }
        psort_dedup();
        ok = nptab == 50;
        for (i = 0; ok && i < nptab; i++) ok = ptab[i] == i;
        CHECK(ok, "psort_dedup: 1000 шумовых в 0..49 -> 0..49 без дублей");
    }

    /* parse_ports: список, диапазон, дубликаты, хвостовая запятая */
    CHECK(parse_ports((char[]){"2379,3306,5432"}) && use_list && nptab == 3 &&
          ptab[0] == 2379 && ptab[1] == 3306 && ptab[2] == 5432,
          "parse_ports список");
    CHECK(parse_ports((char[]){"1-4096"}) && !use_list && plo == 1 && phi == 4096,
          "parse_ports диапазон без списка");
    CHECK(parse_ports((char[]){"1,1,1,3-3"}) && nptab == 2 &&
          ptab[0] == 1 && ptab[1] == 3, "parse_ports дубликаты схлопываются");
    CHECK(!parse_ports((char[]){"80,"}), "parse_ports хвостовая запятая");
    CHECK(!parse_ports((char[]){"abc"}), "parse_ports мусор");

    /* sport_for: инвариант диапазона + детерминизм + разброс */
    {
        unsigned i, okr = 1, okd = 1, uniq = 0;
        static uint16_t seen[2048];
        sport_seed = 0x12345678;
        for (i = 0; i < 65536; i++) {
            uint16_t a = sport_for(i * 2654435761u, i * 40503u + 7);
            if (a < SPORT_BASE || a >= SPORT_BASE + SPORT_SPAN) okr = 0;
            if (a != sport_for(i * 2654435761u, i * 40503u + 7)) okd = 0;
            if (i < 2048) seen[i] = a;
        }
        CHECK(okr, "sport_for всегда в [BASE, BASE+SPAN)");
        CHECK(okd, "sport_for детерминирован (та же пара -> тот же порт)");
        for (i = 0; i < 2048; i++) {
            unsigned j;
            for (j = 0; j < i; j++) if (seen[j] == seen[i]) break;
            if (j == i) uniq++;
        }
        CHECK(uniq > 1900, "sport_for: разброс (>93% уникальных на 2048 целей)");
    }

    /* next_index: БИЕКТИВНОСТЬ перестановки — каждый индекс [0,range)
       ровно один раз за полный обход (постулат 2.4 для перестановок) */
    {
        uint32_t ranges[] = { 1, 2, 3, 7, 8, 100, 1000 };
        unsigned r, okall = 1;
        /* связка seen[]/ranges[] — проверкой, не «на глаз»: capacity
           seen обязан покрывать max(ranges), иначе нижний тест — чтение
           за границей; при добавлении большого диапазона в ranges[] этот
           CHECK упадёт раньше, чем случится out-of-bounds */
        #define PERM_SEEN_CAP 1000
        static uint32_t seen[PERM_SEEN_CAP];
        uint32_t maxr = 0;
        for (r = 0; r < sizeof ranges / sizeof ranges[0]; r++)
            if (ranges[r] > maxr) maxr = ranges[r];
        CHECK(maxr <= PERM_SEEN_CAP, "seen[] покрывает max(ranges) — связка держится проверкой");
        for (r = 0; r < sizeof ranges / sizeof ranges[0]; r++) {
            uint32_t range = ranges[r], i;
            perm_range = range;
            perm_mask = 0;
            while ((uint64_t)perm_mask + 1 < range) perm_mask = perm_mask * 2 + 1;
            perm_state = mix32(range * 3 + 1);   /* разные сиды — разные обходы */
            for (i = 0; i < range; i++) seen[i] = 0;
            for (i = 0; i < range; i++) seen[next_index()]++;
            for (i = 0; i < range; i++) if (seen[i] != 1) { okall = 0; break; }
        }
        CHECK(okall, "next_index: биекция на {1,2,3,7,8,100,1000} (каждый ровно 1 раз)");
        /* сид-зависимость порядка: первые шаги двух обходов различаются.
           Маска — ТЕМ ЖЕ циклом, что и выше: один способ построения во
           всём файле, без литералов, дублирующих расчёт */
        {
            uint32_t s1[8], s2[8], i;
            int diff = 0;
            perm_range = 100;
            perm_mask = 0;
            while ((uint64_t)perm_mask + 1 < perm_range)
                perm_mask = perm_mask * 2 + 1;
            perm_state = mix32(1);
            for (i = 0; i < 8; i++) s1[i] = next_index();
            perm_state = mix32(2);
            for (i = 0; i < 8; i++) s2[i] = next_index();
            for (i = 0; i < 8; i++) if (s1[i] != s2[i]) { diff = 1; break; }
            CHECK(diff, "next_index: порядок зависит от сида");
        }
    }

    get_entropy();   /* дым: не падает; значение не ассертим — оно временно-сеевое */

    /* aimd_step: инвариант — результат всегда в [AIMD_MIN_PPS, PPS_MAX];
       перегрузка режет вдвое до пола, чистое окно растёт на >=16 до потолка */
    CHECK(aimd_step(160, 0) == 176, "aimd рост 160 (+16)");
    CHECK(aimd_step(100, 0) == 116, "aimd рост минимум +16");
    CHECK(aimd_step(PPS_MAX, 0) == PPS_MAX, "aimd рост упирается в потолок");
    CHECK(aimd_step(PPS_MAX - 8, 0) == PPS_MAX, "aimd рост не превышает потолок");
    CHECK(aimd_step(160, 1) == 80, "aimd перегрузка: 160/2");
    CHECK(aimd_step(50, 1) == AIMD_MIN_PPS, "aimd перегрузка не ниже пола");
    CHECK(aimd_step(AIMD_MIN_PPS, 1) == AIMD_MIN_PPS, "aimd пол устойчив к делению");
    {   /* свёртка инварианта: из любого старта в диапазоне любой шаг остаётся
           в диапазоне — равносильно биективности для перестановок: проверка
           всех входов, а не выборочных */
        unsigned i, ok = 1;
        for (i = AIMD_MIN_PPS; i <= PPS_MAX; i++) {
            uint32_t up = aimd_step(i, 0), dn = aimd_step(i, 1);
            if (up < AIMD_MIN_PPS || up > PPS_MAX ||
                dn < AIMD_MIN_PPS || dn > PPS_MAX) { ok = 0; break; }
        }
        CHECK(ok, "aimd инвариант диапазона на всех входах [32..10000]");
    }

    if (fails) { printf("== %d провалов ==\n", fails); return 1; }
    printf("== все инварианты держатся ==\n");
    return 0;
}
