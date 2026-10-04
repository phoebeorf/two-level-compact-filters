# Bitcoin Filter Thesis

A university thesis project investigating grouped and hierarchical Bitcoin block filters, implemented incrementally in Go.

## Motivation and Research Question

Lightweight clients use compact block filters to identify potentially relevant blocks without downloading every full block. Standard Neutrino-style filtering operates per block.

Can grouping N consecutive blocks and introducing higher-level filters reduce bandwidth or computation compared with per-block filtering? The evaluation must also consider false positives, storage, and privacy. Improvements are a hypothesis, not an established result.

## Current Status

Milestones 1 and 2 are complete, and configurable inclusive range extraction for Milestone 3 has been verified for heights 170 through 175. For each height, the program uses cookie-authenticated RPC to call getblockhash(height), then getblock(hash, 3). It converts the RPC response into a separate thesis extraction model and writes indented JSON to `data/extracted/block-<height>.json`. Each block keeps its own height, hash, transactions, inputs, and outputs. Scripts are currently retained as hex strings.

Coinbase inputs have null `previous_txid`, `previous_vout`, and `prevout`. Normal inputs preserve their outpoint; unavailable prevout data is represented as null rather than an invented empty script. Grouping, filtering, and experiments remain planned. No experimental results exist yet.

## Prerequisites and Running

The module declares Go 1.27.1. The development environment is WSL Ubuntu with VS Code. No third-party Go dependencies are currently required.

The current program requires a local mainnet Bitcoin Core RPC server at http://127.0.0.1:8332/ and a readable authentication cookie at $HOME/.bitcoin/.cookie. Custom paths and endpoints are not configurable yet. Core must retain each requested block; input prevout information also depends on undo-data availability.

Run from the repository root:

```bash
go run . -start 170 -end 175
```

Both endpoints are inclusive. Each flag defaults to 170; to select another range, supply both. A single-block range such as `-start 170 -end 170` is supported. The program validates start >= 0 and end >= start before reading credentials or making RPC requests, and rejects unexpected positional arguments.

After each successful write and close, progress is printed as `Extracted block 170 -> data/extracted/block-170.json`. The program creates missing output directories and replaces existing files for the requested heights. Paths are relative to the working directory. The cookie is read once per run and the HTTP client is reused; processing is sequential.

Retrieval, decoding, and write errors stop the run with the affected height and a nonzero exit status. Earlier successful files remain. If Core is still syncing or a requested block has been pruned, it must become available before extraction can succeed; the program does not skip unavailable blocks or retry requests. Missing prevout information remains an explicit null in the JSON model, rather than a whole-block retrieval failure.

## Architecture and Project Structure

Currently, all application logic lives in main.go, including separate RPC-decoding and extracted-data structs, reusable RPC/block-retrieval/writing helpers, and the range loop. go.mod defines the module github.com/phoebeorf/bitcoin-filter-thesis; AGENTS.md records development requirements; .gitignore excludes selected local files and artifacts. README.md and docs/implementation-notes.md provide project and development documentation. Generated datasets live under data/, which remains ignored by Git.

The planned pipeline is: Bitcoin Core RPC -> block extraction -> script elements identified by block and input/output origin -> configurable grouping -> filter construction/querying -> measurements and cost analysis. scriptPubKey bytes, rather than address strings, will be the fundamental representation. Additional packages will be introduced only as needed.

## Milestones

1. Workspace: completed; compile and run a minimal Go application.
2. One-block extraction: completed; block 170 retrieval, input/output extraction, and the separate JSON model are verified.
3. Multiple-block extraction: implemented and verified for the inclusive range 170-175 and the single-height range 170-170; each block is exported separately. Negative starts and reversed ranges are rejected.
4. Block grouping: planned; configure N while preserving block boundaries.
5. Filter construction: planned; investigate Bloom filters and GCS with adjustable parameters.
6. Filter querying: planned; query single or multiple wallet elements and classify matches.
7. Neutrino baseline: planned; measure per-block behavior with N = 1.
8. Grouped/hierarchical filtering: planned; document the protocol and evaluate its trade-offs.
9. Experimental evaluation: planned; target approximately 3-6 months of real blocks and export reproducible measurements.

Measurements will cover filter bytes, query time, false positives, block downloads, and total bandwidth. The experimental dataset and historical-data availability still need verification.
