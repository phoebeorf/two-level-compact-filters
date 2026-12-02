# Two-Level Compact Filters for Bitcoin Light Clients

**Phoebe Orfanaku**

Department of Informatics and Telecommunications, UoA

## Overview

This repository contains the Go prototype and the experiment tooling for my
academic thesis on Bitcoin light clients and compact block filtering.

**Research question:** Can grouping N consecutive Bitcoin blocks under compact
filters reduce light-client communication and computation costs compared with
standard per-block BIP158 Basic filtering?

The two-level design adds a group filter over N consecutive blocks. A client
queries the group filter first; only if it matches are the standard BIP158
filters of the group's blocks queried to find candidate blocks. The prototype
implements both levels, classifies every result against ground truth from the
exact block contents, and computes the cost quantities used in the thesis.
Implementation details are in Chapter 5 of the thesis and the experimental
setup in Chapter 6.

## Results

On 26,208 mainnet blocks (heights 903,168–929,375) with 75 synthetic query sets:

- Best overall: N = 256 with the standard P = 19, 24.9% lower modelled communication cost than per-block BIP158 filters.
- The best group size falls as wallet activity grows: 59.3% lower for wallets without activity (N = 2016), 5.0% for the most active (N = 16).
- With activity dispersed over the interval, N = 2016 costs more than the baseline.
- Larger group-filter parameters (P = 21, 23) never reduced the total cost.

Communication is modelled from filter and block sizes; see the thesis for the full results and limitations.

## Development Approach

To make the problem manageable, I broke it down into nine milestones and worked through them incrementally. My goal was to validate each layer before moving to the next one, especially where Bitcoin-specific behavior or BIP158 compatibility could easily be implemented incorrectly.

The milestones were:

1. Project and Bitcoin Core setup
2. Single-block data extraction
3. Multiple-block range extraction
4. Configurable grouping by N
5. BIP158 element and GCS construction
6. Single and multiple filter queries
7. Verified N=1 baseline against Bitcoin Core
8. Experimental N>1 grouped-filter prototype
9. Large-scale evaluation and cost comparison

This incremental approach allowed me to separate data extraction, protocol correctness, experimental design, and evaluation, instead of implementing the whole system at once. All nine milestones are complete.

## Tech Stack

- **Go 1.27.1**, implementation language
- **Bitcoin Core 31.1.0**, blockchain data and reference filters
- **JSON-RPC**, communication with Bitcoin Core
- **btcsuite/btcutil/gcs v1.1.6**, GCS construction and querying
- **Python 3 (standard library only)**, result analysis
- **BIP157 / BIP158**, compact-filter protocol references

## Architecture

Bitcoin Core RPC or local cache -> extracted blocks -> compact per-block records -> one group at a time -> group and BIP158 filters -> two-level queries -> CSV results.

RPC decoding and thesis extraction models are separate; block boundaries, input/output provenance and the serialized block size are preserved. Standard N=1 filters use BIP158 block keys and P=19/M=784931. N>1 filters encode the unique script union of the group with an experimental v1 key, the first 16 bytes of a SHA-256 over a domain tag, the group metadata and the ordered block hashes. They are built from the union, not by combining existing filter bytes.

Blocks are processed one group at a time: each loaded block is reduced to its height, hash, size, transaction count and deduplicated elements, and at most one group is held in memory. N is a maximum size; a partial final group remains experimental for N>1, even with one block.

With query sets, each group filter is queried with a whole set at once; a positive group causes the BIP158 filter of every block in the group to be queried, with no early termination. Ground truth comes from the exact element set of each block. A relevant block that is not a candidate, or a relevant group whose filter does not match, stops the run as a bug.

## Project Structure

```text
.
├── main.go                     # RPC, extraction, cache, filters, keys, queries, CLI
├── experiment.go               # Multi-parameter evaluation, timing repetitions, run manifest
├── profiles.go                 # Client profile generator (thesis Section 6.4)
├── main_test.go                # Tests for extraction, filters, keys, cache, queries, metrics
├── profiles_test.go            # Tests for the profile generator
├── scripts/
│   ├── run-experiments.sh      # Runs the Chapter 6 experiments
│   └── analyze-results.py      # Generates the thesis tables, figure data and values
├── go.mod
├── go.sum
├── .gitignore
└── README.md
```

## Design Decisions

- Combined queries avoid btcutil's `HashMatchAny`, which indexes filter values by their low 32 bits and can add false matches when N·M exceeds 2^32; `ZipMatchAny` is called instead.
- `scriptPubKey` is the internal filter representation.
- Inputs use previous-output `scriptPubKey` values.
- Coinbase inputs add no previous-output element.
- Empty scripts are excluded.
- Output `OP_RETURN` scripts are excluded.
- Raw scripts are deduplicated before GCS construction.
- Missing required prevouts cause explicit failures.
- `N=1` preserves standard BIP158 behavior and always uses P=19, M=784931.
- `N>1` uses our experimental grouped-filter definition; its P and M can be changed.
- Group keys depend on ordered block membership.
- Group keys are deterministic and public.
- `P` and `M` remain independent parameters and do not enter the group key.
- MATCH means possibly present, not proof.
- Output files are never overwritten.

## Usage

Prerequisites: Go matching the module's declared 1.27.1 version. Online runs need a local mainnet Bitcoin Core RPC at http://127.0.0.1:8332/, authenticated with `$HOME/.bitcoin/.cookie`; Core must retain the requested blocks and their undo data, and N=1 verification needs `-blockfilterindex`. Offline runs need only the cache.

### Building filters

```bash
go run . -start 170 -end 175 -group-size 1          # N=1, verified against Core's getblockfilter
go run . -start 170 -end 175 -group-size 3          # experimental groups
go run . -start 170 -end 175 -group-size 3 -query 51 -query 52
go run . -offline -start 903168 -end 929375 -group-size 256 -csv groups.csv
```

`-start` and `-end` are inclusive and default to 170; `-group-size` defaults to 1. `-query` takes script hex and can be repeated. `-csv` writes one row per group (blocks, transactions, element counts, filter bytes, block bytes). For N>1, `-group-p` and `-group-m` set other group-filter parameters.

### Cache and offline mode

Extracted blocks are cached as gzip-compressed JSON files, `block-N.json.gz`, in `-cache-dir` (default `data/extracted`, ignored by Git). Online, the program calls `getblockhash` for each height and calls `getblock` only when the cached file does not hold that hash; `-refresh` refetches every block. A corrupt cache file stops the run with an error naming the file. Files are written atomically. Each entry records the block size; a fetched block without a size is not written.

`-offline` reads every block from the cache only: no cookie, no RPC and no Core verification. It cannot be combined with `-refresh`.

### Client profiles

```bash
go run . -offline -start 903168 -end 929375 \
  -generate-profiles results/profiles.json -profiles-manifest results/profiles-manifest.csv
```

This generates the 75 query sets of thesis Section 6.4 (15 profiles, 5 seeds each) from the cache, with base seed `-profile-seed` (default 20261112). It works only with `-offline` and on its own.

### Two-level evaluation

```bash
go run . -offline -start 903168 -end 929375 -group-size 256 \
  -group-params 19:784931,21:3139724,23:12558895 \
  -query-sets results/profiles.json -results-csv results.csv \
  -timing-warmup 1 -timing-repeats 5 \
  -run-manifest run.json -core-version v31.1.0
```

`-query-sets` reads a JSON array of `{"name", "elements"}` sets and runs the two-level lookup. `-results-csv` writes one row per set and parameter pair with the thesis cost quantities. `-group-params` evaluates several P:M pairs in one pass (N>1 only, not with `-group-p`/`-group-m`). `-timing-warmup` and `-timing-repeats` repeat construction and queries per group and report medians. `-run-manifest` records the commit, versions, hardware and arguments; it needs `-core-version` and refuses a binary built from a modified tree unless `-allow-dirty` is given. These options need `-query-sets`.

### Full experiments and analysis

```bash
scripts/run-experiments.sh /path/outside/the/repo
python3 scripts/analyze-results.py
```

`run-experiments.sh` requires committed code, builds the binary in the given directory outside the repository, refuses to overwrite existing outputs, and runs one offline pass over blocks 903168–929375 for each N in 1, 4, 16, 64, 256, 1024 and 2016, with all query sets in `results/profiles.json`, the three parameter pairs for N>1, one warm-up and five timed repetitions, under `/usr/bin/time -v`. Outputs go to `results/exp/`.

`analyze-results.py` reads `results/` and writes the thesis tables (`tables/ch7-*.tex`), figure data (`figures/data/ch7-*.dat`) and value macros (`tables/ch7-macros.tex`) into `../bitcoin-thesis` (override with `--results` and `--thesis`). It refuses to write anything unless the data pass its consistency checks, and the same inputs give byte-identical outputs.

## Verification

```bash
go test ./...
go run . -start 170 -end 175 -group-size 1
```

N=1 filters were verified byte-for-byte against Bitcoin Core 31.1.0, comparing serialized filter bytes rather than headers, for mainnet blocks 170–175, 800000–800099, and all 26,208 blocks of the experimental interval 903168–929375. The published BIP158 vector expecting 019dfca8 also passes.

Tests cover element selection, deduplication, key byte order, experimental key validation, deterministic construction, the cache, streaming groups, queries, the two-level lookup and its metrics, the multi-parameter and timing logic, the run manifest, and the profile generator. No standard Core comparison exists for our experimental N>1 filters; during the experiments they are checked against ground truth instead.

## Current Status

Extraction, the local cache and offline mode, streaming grouping, standard and experimental GCS construction, two-level querying with ground-truth classification, the profile generator, the experiment script and the analysis script are implemented. The Chapter 6 experiments have been run, and their results are reported in the thesis.

Limitations include fixed local mainnet RPC/cookie paths, reliance on Core's retained block and undo data, no missing-prevout fallback, and no reorganization handling beyond the per-height hash check. Communication cost is computed from filter and block sizes; no BIP157 messages are exchanged. Memory use grows with N, because one whole group is held at a time.

## AI-Assisted Development

AI coding tools were used as a coding assistant, in the same spirit as autocomplete, boilerplate assistance, documentation lookup, debugging, and code review.

However, I designed the architecture and wrote and understand the core implementation: the Bitcoin Core data model, input/output extraction, BIP158 element rules, verified N=1 baseline, experimental grouped-filter design, deterministic group-key derivation, and query behavior. The research decisions are also my own.
