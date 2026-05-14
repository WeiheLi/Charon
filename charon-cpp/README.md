# Charon (C++ reference implementation)

Priority-aware sketch for per-flow measurement. This repo contains the
software reference used in the Charon poster.

## Build

```bash
make
```

Requires a C++14 compiler (g++ ≥ 5.0).

## Run

Place your trace at `./data/0.dat`, then:

```bash
./demo
```

### CLI

```
./demo [memory_kb] [csv_path] [trace_path] [k]
```

| Argument | Default | Meaning |
|---|---|---|
| `memory_kb`  | 100             | Total memory budget (KB) |
| `csv_path`   | `results.csv`   | Where metrics are written |
| `trace_path` | `./data/0.dat`  | Input packet trace |
| `k`          | 4               | Number of hash rows |

Examples:

```bash
./demo 64                                          # 64 KB budget
./demo 64 results_64KB.csv                         # custom CSV
./demo 64 results_64KB.csv ./traces/mawi.dat       # custom trace
./demo 64 results_64KB.csv ./traces/mawi.dat 1     # also override k
```

## Trace format

Each record is 13 bytes; the first 8 bytes are the flow key (e.g.
`src_ip + dst_ip`). The remaining 5 bytes are ignored — priorities are
assigned by the demo according to a Zipf distribution (alpha = 2.5).

Public traces such as CAIDA and MAWI work directly once preprocessed
into this layout.

## Output

`results.csv` contains F1, recall, per-priority ARE/AAE, throughput,
and high-priority capture counts. The console mirrors the same numbers
and prints the final observed `p_max`.
