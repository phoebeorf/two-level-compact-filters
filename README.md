# Two-Level Compact Filters for Bitcoin Light Clients

**Phoebe Orfanaku**

Department of Informatics and Telecommunications, UoA

## Overview

This repository contains the Go prototype for my academic thesis on Bitcoin
light clients and compact block filtering.

**Research question:** Can grouping N consecutive Bitcoin blocks under compact
filters reduce light-client communication and computation costs compared with
standard per-block BIP158 Basic filtering?

The intended two-level design uses a group filter to decide whether lower-level
per-block filters need examination. The current prototype implements extraction,
grouped-filter construction, and querying; two-level retrieval remains planned.
Cost reductions and privacy improvements are hypotheses, not established results.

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

This incremental approach allowed me to separate data extraction, protocol correctness, experimental design, and evaluation, instead of implementing the whole system at once.

## Tech Stack

- **Go 1.27.1**, implementation language
- **Bitcoin Core 31.1.0**, blockchain data and reference filters
- **JSON-RPC**, communication with Bitcoin Core
- **btcsuite/gcs**, GCS construction and querying
- **BIP157 / BIP158**, compact-filter protocol references

## Architecture

Bitcoin Core RPC -> extracted blocks -> consecutive groups -> GCS filters -> queries.

RPC decoding and thesis extraction models are separate; block boundaries and input/output provenance are preserved. Standard N=1 filters use BIP158 block keys and P=19/M=784931. N>1 filters encode the unique script union with our experimental v1 key derived from a domain tag, metadata, and ordered block hashes, not by combining existing filter bytes.

N is a maximum size. Partial groups remain experimental for requested N>1, even with one block. The key supports reproducibility, not authentication. Construction uses btcutil/gcs v1.1.6; queries reuse constructed filters with the same key and parameters.

## Project Structure

```text
.
├── main.go       # Extraction, grouping, filters, querying
├── main_test.go  # Unit and compatibility tests
├── go.mod
├── go.sum
├── .gitignore
└── README.md
```

## Design Decisions

- `scriptPubKey` is the internal filter representation.
- Inputs use previous-output `scriptPubKey` values.
- Coinbase inputs add no previous-output element.
- Empty scripts are excluded.
- Output `OP_RETURN` scripts are excluded.
- Raw scripts are deduplicated before GCS construction.
- Missing required prevouts cause explicit failures.
- `N=1` preserves standard BIP158 behavior.
- `N>1` uses our experimental grouped-filter definition.
- Group keys depend on ordered block membership.
- Group keys are deterministic and public.
- `P` and `M` remain independent parameters.
- MATCH means possibly present, not proof.

## Usage

Prerequisites: Go matching the module's declared 1.27.1 version and local mainnet Bitcoin Core RPC at http://127.0.0.1:8332/. Authentication uses $HOME/.bitcoin/.cookie without hard-coded credentials. Core must retain the requested blocks and required prevout data; N=1 verification also requires an available Basic filter index.

Run from the repository root:

```bash
go run . -start 170 -end 175 -group-size 1
go run . -start 170 -end 175 -group-size 3
go run . -start 170 -end 175 -group-size 3 -query 51 -query 52
go run . -start 170 -end 175 -cache-dir /tmp/block-cache
go run . -start 170 -end 175 -refresh
```

Extracted blocks are cached as gzip-compressed JSON files, `block-N.json.gz`, in `-cache-dir` (default `data/extracted`). For each height the program always calls `getblockhash`. It skips `getblock` only when the cached file holds that same hash. A different hash, for example after a reorg, triggers a refetch and overwrites the file. `-refresh` ignores the cache and refetches every block. A corrupt cache file (bad gzip or JSON, wrong height, empty hash, no transactions) stops the run with an error naming the file; delete it or rerun with `-refresh`. Files are written atomically via a temporary `.block-N.json.gz.tmp-*` file and a rename. Bitcoin Core RPC is still required with a full cache, both for `getblockhash` and for N=1 verification.

Start/end are inclusive and each defaults to 170. Group-size defaults to 1 and must be positive. Repeat -query for multiple script-hex values; these example scripts are not guaranteed members. Empty, malformed, and odd-length hex is rejected before RPC access. Printed hex is lowercase and query order is preserved. Queries never affect construction.

**MATCH means possibly present, not proof of transaction membership.**
**NO MATCH means absent from this filter's eligible element set**, assuming complete, correct construction and the same key and parameters.

## Verification

```bash
go test ./...
go run . -start 170 -end 175 -group-size 1
```

N=1 filters were verified byte-for-byte against Bitcoin Core 31.1.0 for mainnet blocks 170 through 175, comparing serialized filter bytes rather than headers. The published BIP158 vector expecting 019dfca8 also passes.

Tests cover element selection, deduplication, key byte order, experimental key validation, deterministic construction, and queries. Query verification covers known included scripts, known nonmembers, multiple queries, N=1, N>1, and partial groups. No standard Core comparison exists for our experimental N>1 filters.

These are correctness checks, not measured evidence of lower light-client costs.

## Current Status

Extraction, a per-block local cache, grouping, standard/experimental GCS construction, and single/multiple raw-script queries are implemented. Extracted blocks are cached as `block-N.json.gz` under data/extracted/ by default and ignored by Git; filters remain in memory.

Limitations include fixed local mainnet RPC/cookie paths, fixed CLI filter parameters, full-range memory retention, reliance on Core's retained block/undo data, and no missing-prevout fallback or automatic reorg handling.

No mini-Neutrino, hierarchical retrieval, match-triggered block downloading, or performance evaluation is implemented. No 3-6-month experiment is complete; cost reductions and privacy improvements remain unproven.

## Next Steps

1. Establish a measured N=1 baseline and a reproducible cost model.
2. Implement two-level filtering and define lower-level retrieval behavior.
3. Verify dataset availability and evaluate approximately 3-6 months of blocks.
4. Compare bandwidth, query costs, false positives, storage, and privacy trade-offs.

## AI-Assisted Development

AI coding tools were used as a coding assistant, in the same spirit as autocomplete, boilerplate assistance, documentation lookup, debugging, and code review.

However, I designed the architecture and wrote and understand the core implementation: the Bitcoin Core data model, input/output extraction, BIP158 element rules, verified N=1 baseline, experimental grouped-filter design, deterministic group-key derivation, and query behavior. The research decisions are also my own.
