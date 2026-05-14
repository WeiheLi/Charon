# Charon

`Charon: Stratified Priority Sampling for Differentiated Per-Flow Measurement in High-Speed Networks`

A priority-aware sketch that gives stronger accuracy guarantees to higher-priority flows under a fixed memory budget.

## Layout

- [charon-cpp/](charon-cpp/) â€? C++ reference implementation used in the paper for evaluation (F1, ARE/AAE, throughput) on trace-driven workloads such as CAIDA and MAWI.
- [charon-p4/](charon-p4/) â€? Tofino-1 P4 artefact (k = 3 rows), validated on BF-SDE 9.9.1.

See each subdirectory's README for build and run instructions.
