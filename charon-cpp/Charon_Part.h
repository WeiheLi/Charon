#ifndef CHARON_PART_H
#define CHARON_PART_H

#include <iostream>
#include <cstring>
#include <cstdint>
#include <climits>
#include <cmath>
#include "param.h"

// Charon — Stratified Priority Sampling for Differentiated Per-Flow Measurement
//
// Core mechanism: stratified sampling gate with online p_max tracking
//   sample_rate(p) = (p + 1) / (p_max_observed + 1)
//
// Properties:
//   - Highest priority (p == p_max) is always admitted (rate = 1)
//   - Sample rate is proportional to priority's relative rank
//   - p_max_observed is monotonically non-decreasing, learned online
//   - One online counter (p_max) replaces all prior region splits / tuning constants
//   - Adapts to any priority granularity (4-level, 8-level, LLM-defined)
//
// Data structure: a single k × w array of buckets
//   k rows × num_buckets cells, addressed by k pairwise-independent hashes.
//   Each cell stores (flow key, priority, count) — 11 bytes per cell.

#define CHARON_HASH_NUM 8

#pragma pack(1)
using namespace std;

static unsigned char charon_hash_seed[CHARON_HASH_NUM] = {
    167, 173, 179, 181, 191, 193, 197, 199};

struct Charon_Cell
{
    char key[key_length];
    uint8_t priority;
    uint16_t count;
};

class CharonPart
{
private:
    int num_buckets;
    int k;
    Charon_Cell *buckets;

    BOBHash32 *hash[CHARON_HASH_NUM];

    // Fast per-packet RNG: xorshift64. ~3 ns/call vs ~25 ns for mt19937 +
    // uniform_real_distribution. Quality is sufficient for sampling.
    uint64_t rng_state;
    inline uint64_t rng_next()
    {
        uint64_t x = rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        rng_state = x;
        return x;
    }

    // Online p_max: the maximum priority observed so far
    uint8_t p_max_observed;

    // Integer sampling-threshold table:
    //   sample_threshold[p] = ((p+1) / (p_max+1)) * 2^32  (clamped to UINT32_MAX)
    // Insert keeps the packet iff a fresh uint32 < sample_threshold[priority],
    // matching uniform_real(0,1) < sample_rate(p) but with no FP in the hot path.
    // Recomputed only when p_max changes (≤ 8 times for 8 priority levels).
    uint32_t sample_threshold[256];

    void rebuild_thresholds()
    {
        uint64_t denom = (uint64_t)p_max_observed + 1;
        for (int i = 0; i < 256; i++)
        {
            uint64_t t = ((uint64_t)(i + 1) << 32) / denom;
            if (t > (uint64_t)UINT32_MAX) t = UINT32_MAX;
            sample_threshold[i] = (uint32_t)t;
        }
    }

    // Kept for query: floating-point sample_rate is fine off the hot path.
    inline double sample_rate(uint8_t priority)
    {
        if (p_max_observed == 0) return 1.0;
        if (priority >= p_max_observed) return 1.0;
        return (double)(priority + 1) / (double)(p_max_observed + 1);
    }

    // Cell ordering: lower priority is weaker; tie broken by lower count
    inline bool is_weaker(const Charon_Cell &a, const Charon_Cell &b)
    {
        if (a.priority < b.priority) return true;
        if (a.priority > b.priority) return false;
        return a.count < b.count;
    }

    // Eviction predicate: a tracked flow can only be displaced by a strictly
    // higher-priority arrival.
    inline bool can_evict(uint8_t new_pri, const Charon_Cell &weakest)
    {
        return new_pri > weakest.priority;
    }

public:
    CharonPart(int memory, int k_param = 4)
        : k(k_param), rng_state(0x9E3779B97F4A7C15ULL), p_max_observed(0)
    {
        num_buckets = memory / ((int)sizeof(Charon_Cell) * k);
        printf("[Charon] Charon_Cell size: %lu bytes, num_buckets: %d, k: %d\n",
               sizeof(Charon_Cell), num_buckets, k);
        printf("    Initial p_max_observed: %d (will adapt online)\n", p_max_observed);

        buckets = new Charon_Cell[num_buckets * k];
        memset(buckets, 0, sizeof(Charon_Cell) * num_buckets * k);

        rebuild_thresholds();

        for (int i = 0; i < CHARON_HASH_NUM; i++)
            hash[i] = new BOBHash32(charon_hash_seed[i]);
    }

    ~CharonPart()
    {
        printf("    Final p_max_observed: %d\n", p_max_observed);
        delete[] buckets;
        for (int i = 0; i < CHARON_HASH_NUM; i++) delete hash[i];
    }

    inline int get_hash(const char *key, int j)
    {
        return hash[j]->run(key, key_length) % num_buckets;
    }

    int insert(const char *key, const unsigned char priority)
    {
        // Step 0: update online p_max (rebuild thresholds on change).
        if (priority > p_max_observed)
        {
            p_max_observed = priority;
            rebuild_thresholds();
        }

        // Step 1: stratified admission — pure integer comparison.
        uint32_t r = (uint32_t)rng_next();
        if (r >= sample_threshold[priority]) return 1;

        // Step 2: hit check
        for (int j = 0; j < k; j++)
        {
            int h = get_hash(key, j);
            Charon_Cell &cell = buckets[h * k + j];
            if (cell.count != 0 && memcmp(cell.key, key, key_length) == 0)
            {
                if (cell.count < 4095)
                    cell.count++;
                return 1;
            }
        }

        // Step 3: occupy first empty cell
        for (int j = 0; j < k; j++)
        {
            int h = get_hash(key, j);
            Charon_Cell &cell = buckets[h * k + j];
            if (cell.count == 0)
            {
                memcpy(cell.key, key, key_length);
                cell.priority = priority;
                cell.count = 1;
                return 1;
            }
        }

        // Step 4: evict the weakest of the k candidates only if newcomer is strictly
        // higher priority.
        int weakest_h = get_hash(key, 0);
        Charon_Cell *weakest = &buckets[weakest_h * k + 0];

        for (int j = 1; j < k; j++)
        {
            int h = get_hash(key, j);
            Charon_Cell &cand = buckets[h * k + j];
            if (is_weaker(cand, *weakest))
                weakest = &cand;
        }

        if (can_evict(priority, *weakest))
        {
            memcpy(weakest->key, key, key_length);
            weakest->priority = priority;
            weakest->count = 1;
        }

        return 1;
    }

    int query(const char *key, const unsigned char query_priority, bool &is_captured)
    {
        is_captured = false;

        for (int j = 0; j < k; j++)
        {
            int h = get_hash(key, j);
            Charon_Cell &cell = buckets[h * k + j];
            if (cell.count != 0 && memcmp(cell.key, key, key_length) == 0)
            {
                is_captured = true;
                double estimated = (double)cell.count / sample_rate(cell.priority);
                return (int)estimated;
            }
        }
        return 0;
    }

    uint8_t get_p_max_observed() const { return p_max_observed; }
};

#endif
