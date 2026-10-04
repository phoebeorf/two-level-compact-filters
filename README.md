# Bitcoin Filter Thesis

A university thesis project investigating grouped and hierarchical Bitcoin block filters, implemented incrementally in Go.

## Motivation and Research Question

Lightweight clients use compact block filters to identify potentially relevant blocks without downloading every full block. Standard Neutrino-style filtering operates per block.

Can grouping N consecutive blocks and introducing higher-level filters reduce bandwidth or computation compared with per-block filtering? The evaluation must also consider false positives, storage, and privacy. Improvements are a hypothesis, not an established result.

## Current Status

Milestone 1 and the fixed-block extraction/export step of Milestone 2 are complete. The program uses cookie-authenticated RPC to call getblockhash(170), then getblock(hash, 3). It prints each transaction's inputs and outputs separately, identifies coinbase inputs, and displays spent-output script hex when Core supplies prevout information. It converts the RPC response into a separate thesis extraction model and writes indented JSON to `data/extracted/block-170.json`. Scripts are currently retained as hex strings.

Coinbase inputs have null `previous_txid`, `previous_vout`, and `prevout`. Normal inputs preserve their outpoint; unavailable prevout data is represented as null rather than an invented empty script. Configurable heights, block ranges, grouping, filtering, and experiments remain planned. No experimental results exist yet.

## Prerequisites and Running

The module declares Go 1.27.1. The development environment is WSL Ubuntu with VS Code. No third-party Go dependencies are currently required.

The current program requires a local mainnet Bitcoin Core RPC server at http://127.0.0.1:8332/ and a readable authentication cookie at $HOME/.bitcoin/.cookie. Custom paths and endpoints are not configurable yet. Core must retain block 170 to retrieve it; input prevout information also depends on undo-data availability. Run `go run .` from the repository root; a successful run prints `Block 170`, transaction IDs, labeled inputs, output script hex, and the JSON output path after writing and closing the file successfully. The program creates missing output directories and replaces the JSON file on subsequent runs. Output paths are relative to the working directory.

## Architecture and Project Structure

Currently, all application logic lives in main.go, including separate RPC-decoding and extracted-data structs. go.mod defines the module github.com/phoebeorf/bitcoin-filter-thesis; AGENTS.md records development requirements; .gitignore excludes selected local files and artifacts. README.md and docs/implementation-notes.md provide project and development documentation. Generated datasets live under data/, which remains ignored by Git.

The planned pipeline is: Bitcoin Core RPC -> block extraction -> script elements identified by block and input/output origin -> configurable grouping -> filter construction/querying -> measurements and cost analysis. scriptPubKey bytes, rather than address strings, will be the fundamental representation. Additional packages will be introduced only as needed.

## Milestones

1. Workspace: completed; compile and run a minimal Go application.
2. One-block extraction: fixed-block extraction/export completed; block 170 retrieval, input/output summaries, and the separate JSON extraction model are verified. Configurable heights remain planned.
3. Multiple-block extraction: planned; process reproducible, configurable block ranges.
4. Block grouping: planned; configure N while preserving block boundaries.
5. Filter construction: planned; investigate Bloom filters and GCS with adjustable parameters.
6. Filter querying: planned; query single or multiple wallet elements and classify matches.
7. Neutrino baseline: planned; measure per-block behavior with N = 1.
8. Grouped/hierarchical filtering: planned; document the protocol and evaluate its trade-offs.
9. Experimental evaluation: planned; target approximately 3-6 months of real blocks and export reproducible measurements.

Measurements will cover filter bytes, query time, false positives, block downloads, and total bandwidth. The experimental dataset and historical-data availability still need verification.
