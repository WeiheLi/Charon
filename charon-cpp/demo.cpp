// Charon demo.
//
// Loads a binary packet trace, assigns priorities via a Zipf distribution
// (matching the evaluation protocol in the Charon poster), inserts every
// packet into a Charon sketch, then reports F1 / AAE / ARE / throughput
// broken down by priority class.
//
// Usage:
//     ./demo                                  # 100 KB, results.csv, ./data/0.dat
//     ./demo 64                               # 64 KB budget
//     ./demo 64 results_64KB.csv              # custom CSV path
//     ./demo 64 results_64KB.csv ./traces/mawi.dat
//
// Trace format: each record is 13 bytes; the first 8 bytes are the flow key.

#include "Charon.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <iostream>
#include <numeric>
#include <random>
#include <string>
#include <unordered_map>
#include <vector>

using namespace std;

#pragma pack(1)
struct PacketRecord
{
    unsigned char priority;
    char          key[13];
};
#pragma pack()

typedef vector<PacketRecord> Trace;

static ofstream csv_out;
static bool     csv_header_written        = false;
static int      global_high_priority_count = 0;

// Assigns each flow a priority in [0, num_levels) drawn from a Zipf(alpha)
// distribution. Higher Zipf alpha = more flows concentrated in priority 0
// (the lowest), matching the poster's "long tail" assumption.
static int init_priority(unordered_map<string, int> &read_freq,
                         unordered_map<string, int> &priority_list,
                         double alpha,
                         int    num_levels  = 8,
                         int    random_seed = 123)
{
    mt19937                          generator(random_seed);
    uniform_real_distribution<double> distribution(0.0, 1.0);

    vector<double> probs(num_levels, 0.0);
    double         norm = 0.0;
    for (int i = 0; i < num_levels; i++)
    {
        probs[i] = 1.0 / pow(i + 1, alpha);
        norm    += probs[i];
    }
    for (int i = 0; i < num_levels; i++)
        probs[i] /= norm;

    vector<double> cumulative(num_levels, 0.0);
    partial_sum(probs.begin(), probs.end(), cumulative.begin());

    printf("Zipf alpha for priority assignment: %f\n", alpha);

    int counts[8] = {0};
    global_high_priority_count = 0;
    for (auto &item : read_freq)
    {
        double rd = distribution(generator);
        for (int k = 0; k < num_levels; k++)
        {
            if (rd <= cumulative[k])
            {
                priority_list[item.first] = k;
                counts[k]++;
                if (k >= 6) global_high_priority_count++;
                break;
            }
        }
    }

    printf("-------------------------------------\n");
    for (int i = 0; i < num_levels; i++)
        printf("(Priority %d) %d flows, %.2f%% of all\n",
               i, counts[i],
               ((double)counts[i]) / priority_list.size() * 100);

    return priority_list.size();
}

static void read_trace(const char *trace_path, Trace &trace)
{
    FILE *fin = fopen(trace_path, "rb");
    if (fin == NULL)
    {
        printf("Failed to open %s\n", trace_path);
        exit(1);
    }
    cout << trace_path << endl;

    PacketRecord tmp;
    trace.clear();
    while (fread(&tmp.key, 1, 13, fin) == 13)
        trace.push_back(tmp);
    fclose(fin);
    printf("Read %s, %zu packets\n", trace_path, trace.size());
}

static void evaluate(Charon &sketch,
                     Trace  &trace,
                     const char *sketch_name,
                     unordered_map<string, int> &read_freq,
                     unordered_map<string, int> &priority_list)
{
    printf("\n========================================\n");
    printf("Evaluating: %s\n", sketch_name);
    printf("========================================\n");

    int   packet_cnt = (int)trace.size();
    clock_t start    = clock();
    for (int i = 0; i < packet_cnt; i++)
        sketch.insert(trace[i].key, trace[i].priority);
    clock_t end = clock();

    double AE_all = 0, RE_all = 0;
    double AE_prior = 0, RE_prior = 0;
    double AE_low = 0, RE_low = 0;
    double RE_per_pri[8] = {0};
    double AE_per_pri[8] = {0};
    int    count_all = 0, count_prior = 0, count_low = 0;
    int    count_per_pri[8] = {0};
    int    captured_high_priority = 0;

    for (const auto &it : priority_list)
    {
        const char *key             = it.first.c_str();
        int         actual_priority = it.second;
        bool        is_captured     = false;
        int         estimated_count = sketch.query(key, actual_priority, is_captured);
        int         actual_freq     = read_freq[it.first];
        int         error           = abs(actual_freq - estimated_count);
        double      relative_error  = (double)error / (double)actual_freq;

        AE_all += error; RE_all += relative_error; count_all++;

        if (actual_priority >= 6)
        {
            AE_prior   += error;
            RE_prior   += relative_error;
            count_prior++;
            if (is_captured) captured_high_priority++;
        }
        else
        {
            AE_low += error;
            RE_low += relative_error;
            count_low++;
        }

        RE_per_pri[actual_priority]    += relative_error;
        AE_per_pri[actual_priority]    += error;
        count_per_pri[actual_priority] += 1;
    }

    double AAE_all   = count_all   ? AE_all   / count_all   : 0;
    double ARE_all   = count_all   ? RE_all   / count_all   : 0;
    double AAE_prior = count_prior ? AE_prior / count_prior : 0;
    double ARE_prior = count_prior ? RE_prior / count_prior : 0;
    double AAE_low   = count_low   ? AE_low   / count_low   : 0;
    double ARE_low   = count_low   ? RE_low   / count_low   : 0;

    printf("AAE_all:   %f, ARE_all:   %f\n", AAE_all,   ARE_all);
    printf("AAE_prior: %f, ARE_prior: %f\n", AAE_prior, ARE_prior);
    printf("AAE_low:   %f, ARE_low:   %f\n", AAE_low,   ARE_low);

    double WRE    = 0;
    int    Wcount = 0;
    double ARE_per_priority[8] = {0};
    double AAE_per_priority[8] = {0};
    for (int i = 0; i < 8; i++)
    {
        Wcount += count_per_pri[i] * (i + 1);
        WRE    += RE_per_pri[i] * (i + 1);
        if (count_per_pri[i] > 0)
        {
            ARE_per_priority[i] = RE_per_pri[i] / count_per_pri[i];
            AAE_per_priority[i] = AE_per_pri[i] / count_per_pri[i];
            printf("(Priority %d) ARE: %f, AAE: %f (count=%d)\n",
                   i, ARE_per_priority[i], AAE_per_priority[i], count_per_pri[i]);
        }
    }
    double WARE = Wcount ? (WRE / Wcount) : 0;
    if (Wcount) printf("WARE: %f\n", WARE);

    double recall = 0, f1 = 0;
    if (global_high_priority_count > 0)
    {
        recall = (double)captured_high_priority / global_high_priority_count;
        f1     = 2 * recall / (1 + recall);
        printf("captured_high_priority: %d, real_high_priority: %d\n",
               captured_high_priority, global_high_priority_count);
        printf("High-Priority Recall:    %f\n", recall);
        printf("High-Priority Precision: 1.000000\n");
        printf("High-Priority F1-Score:  %f\n", f1);
    }

    double ms   = ((double)(end - start)) / CLOCKS_PER_SEC * 1000.0;
    double mpps = (ms > 0) ? ((double)packet_cnt / 1000.0 / ms) : 0;
    printf("Time: %f ms, Throughput: %f Mpps\n", ms, mpps);

    // ----- CSV -----
    if (!csv_header_written)
    {
        csv_out << "sketch_name,F1,Recall,ARE_high_prio,ARE_low_prio,ARE_all,WARE,"
                << "ARE_p0,ARE_p1,ARE_p2,ARE_p3,ARE_p4,ARE_p5,ARE_p6,ARE_p7,"
                << "AAE_all,AAE_high_prio,AAE_low_prio,"
                << "AAE_p0,AAE_p1,AAE_p2,AAE_p3,AAE_p4,AAE_p5,AAE_p6,AAE_p7,"
                << "Throughput_Mpps,Time_ms,"
                << "captured_high_prio,real_high_prio\n";
        csv_header_written = true;
    }
    csv_out << sketch_name << ","
            << f1     << ","
            << recall << ","
            << ARE_prior << ","
            << ARE_low   << ","
            << ARE_all   << ","
            << WARE      << ",";
    for (int i = 0; i < 8; i++) csv_out << ARE_per_priority[i] << ",";
    csv_out << AAE_all   << ","
            << AAE_prior << ","
            << AAE_low   << ",";
    for (int i = 0; i < 8; i++) csv_out << AAE_per_priority[i] << ",";
    csv_out << mpps << ","
            << ms   << ","
            << captured_high_priority << ","
            << global_high_priority_count << "\n";
    csv_out.flush();
}

static void run(Trace &trace, int memory_bytes, int k)
{
    int packet_cnt = (int)trace.size();
    unordered_map<string, int> read_freq;
    unordered_map<string, int> priority_list;

    for (int i = 0; i < packet_cnt; ++i)
    {
        string str((const char *)(trace[i].key), key_length);
        read_freq[str]++;
    }
    printf("%d packets\n%zu flows\n", packet_cnt, read_freq.size());

    double alpha = 2.5;       // poster default; ~76% of flows in priority 0, ~0.4% in 7
    init_priority(read_freq, priority_list, alpha);
    for (int i = 0; i < packet_cnt; i++)
    {
        string str(trace[i].key, key_length);
        trace[i].priority = (unsigned char)priority_list[str];
    }

    Charon sketch(memory_bytes, k);
    evaluate(sketch, trace, "Charon", read_freq, priority_list);
}

int main(int argc, char **argv)
{
    int         memory_kb  = (argc >= 2) ? atoi(argv[1])  : 100;
    const char *csv_path   = (argc >= 3) ? argv[2]        : "results.csv";
    const char *trace_path = (argc >= 4) ? argv[3]        : "./data/0.dat";
    int         k          = (argc >= 5) ? atoi(argv[4])  : 4;

    int memory_bytes = memory_kb * 1024;

    csv_out.open(csv_path);
    if (!csv_out.is_open())
    {
        printf("Failed to open %s\n", csv_path);
        return 1;
    }
    printf("[main] memory=%d KB, k=%d, csv=%s, trace=%s\n",
           memory_kb, k, csv_path, trace_path);

    Trace trace;
    read_trace(trace_path, trace);
    run(trace, memory_bytes, k);

    csv_out.close();
    printf("\n[CSV] Results written to %s\n", csv_path);
    return 0;
}
