# Bitcoin Filter Thesis

A university thesis project investigating grouped and hierarchical Bitcoin block filters, implemented incrementally in Go.

## Motivation and Research Question

Lightweight clients use compact block filters to identify potentially relevant blocks without downloading every full block. Standard Neutrino-style filtering operates per block.

Can grouping N consecutive blocks and introducing higher-level filters reduce bandwidth or computation compared with per-block filtering? The evaluation must also consider false positives, storage, and privacy. Improvements are a hypothesis, not an established result.

## Current Status

Milestones 1 and 2 are complete, and configurable inclusive range extraction for Milestone 3 has been verified for heights 170 through 175. For each height, the program uses cookie-authenticated RPC to call getblockhash(height), then getblock(hash, 3). It converts the RPC response into a separate thesis extraction model and writes indented JSON to `data/extracted/block-<height>.json`. Each block keeps its own height, hash, transactions, inputs, and outputs. Scripts are currently retained as hex strings.

Coinbase inputs have null `previous_txid`, `previous_vout`, and `prevout`. Normal inputs preserve their outpoint; unavailable prevout data is represented as null rather than an invented empty script. Milestone 4 adds in-memory grouping of consecutive extracted blocks with configurable maximum group size N. Milestone 5A collects deduplicated raw script elements using BIP158 Basic-filter selection rules. Milestone 5B constructs standard per-block Basic GCS filters for group-size=1 and verifies their bytes against Bitcoin Core. Milestone 5C constructs experimental grouped GCS filters for requested N>1 using a frozen public v1 key derivation. Milestone 6 supports individual raw-script queries against both constructions. Performance experiments remain planned. No experimental results exist yet.

## Prerequisites and Running

The module declares Go 1.27.1. The development environment is WSL Ubuntu with VS Code. Basic GCS construction uses github.com/btcsuite/btcd/btcutil/gcs from the pinned btcutil v1.1.6 module; go.mod and go.sum record the dependency versions and checksums.

The current program requires a local mainnet Bitcoin Core RPC server at http://127.0.0.1:8332/ and a readable authentication cookie at $HOME/.bitcoin/.cookie. Custom paths and endpoints are not configurable yet. Core must retain each requested block; input prevout information also depends on undo-data availability.

Run from the repository root:

```bash
go run . -start 170 -end 175 -group-size 3
```

Both endpoints are inclusive. The start and end flags each default to 170; to select another range, supply both. A single-block range such as `-start 170 -end 170` is supported. The group-size flag defaults to 1 and must be positive. The program validates start >= 0, end >= start, and group-size > 0 before reading credentials or making RPC requests, and rejects unexpected positional arguments.

After each successful write and close, progress is printed as `Extracted block 170 -> data/extracted/block-170.json`. The program creates missing output directories and replaces existing files for the requested heights. Paths are relative to the working directory. The cookie is read once per run and the HTTP client is reused; processing is sequential.

After the entire range is extracted successfully, groups are formed in extraction order, anchored at the requested start height. For the example above, the summaries are:

```text
Group 0: blocks 170-172
  input elements: 1 (eligible occurrences)
  output elements: 5 (eligible occurrences)
  unique elements: 5
  serialized filter bytes: 14
  construction: experimental grouped GCS v1
Group 1: blocks 173-175
  input elements: 0 (eligible occurrences)
  output elements: 3 (eligible occurrences)
  unique elements: 3
  serialized filter bytes: 9
  construction: experimental grouped GCS v1
```

N is a maximum, so a smaller final group is allowed. For heights 170-175, N=4 produces groups 170-173 and 174-175. N=1 constructs standard per-block Basic filters. N>1 encodes the experimental deduplicated union across blocks, not a BIP158-standard group filter. Neither case measures a complete Neutrino baseline yet.

All successfully exported blocks are retained in memory for grouping, so memory use grows with the requested range. Groups preserve whole blocks and their input/output separation. No group JSON files are written; the existing per-block files remain the persisted dataset, and data/ remains ignored by Git.

Retrieval, decoding, and write errors stop the run with the affected height and a nonzero exit status. Earlier successful files remain. If Core is still syncing or a requested block has been pruned, it must become available before extraction can succeed; the program does not skip unavailable blocks or retry requests. Missing prevout information remains an explicit null in the JSON model, rather than a whole-block retrieval failure.

## Basic-Filter Element Preparation

The collectors operate only on ExtractedBlock and BlockGroup. Stored script hex is decoded into raw bytes. Nonempty previous-output scripts from non-coinbase inputs are included, as are nonempty output scripts unless their first byte is OP_RETURN (0x6a). Coinbase outputs are still considered. Script type strings do not determine inclusion; a later 0x6a byte does not exclude an output, and an input-derived script beginning with 0x6a is not excluded.

Malformed hex and missing required non-coinbase prevouts cause contextual errors rather than a partial element collection. Extraction JSON may preserve prevout as null, but collection cannot claim completeness when that data is unavailable. Empty scripts are skipped, matching Bitcoin Core's reference behavior. See [BIP158](https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki#contents) and [Core's element collector](https://github.com/bitcoin/bitcoin/blob/v31.0/src/blockfilter.cpp#L174).

Input and output counts are eligible occurrences before deduplication; total elements is the number of unique raw scripts in the combined set. Duplicates are removed within each block and across a group, including between inputs and outputs. For block 170, the verified counts are one input occurrence, three output occurrences, and three unique scripts. All six extracted JSON files remain byte-for-byte unchanged by this step.

Run `go test ./...` for tests covering selection, byte decoding, errors, deduplication, counts, group unions, per-block GCS compatibility, and experimental group-key/construction behavior.

## Per-Block Basic GCS Verification

Run `go run . -start 170 -end 175 -group-size 1` to construct and verify per-block filters. Construction uses P=19 and M=784931. The 32-byte RPC block hash is hex-decoded, reversed into Bitcoin Core internal byte order, and its first 16 bytes are used as the key. btcsuite handles SipHash-2-4, multiply-high range mapping, sorting, and Golomb-Rice encoding. NBytes() supplies the CompactSize unique-element count followed by the compressed bitstream; Bytes() omits the count and NPBytes() adds an unwanted P byte.

The existing cookie-authenticated RPC helper calls getblockfilter(hash, "basic"). Its filter hex is decoded and compared directly to our serialized bytes, not to the filter header. The Basic filter index must be enabled and have indexed the requested block. Against Bitcoin Core 31.1.0, each mainnet block from 170 through 175 reported MATCH. The published testnet genesis BIP158 vector also passed with exact hex 019dfca8; the empty filter test produces 00.

Key, collection, or encoding errors are CONSTRUCTION FAILURE. Reference RPC/decoding failures are REFERENCE UNAVAILABLE, never MATCH. Unavailable references or mismatches make verification exit unsuccessfully after reporting reference results. Existing extraction files remain byte-for-byte unchanged and no filter files are written.

## Experimental Grouped GCS v1

For requested group-size>1, each group is encoded once from collectGroupBasicElements's unique raw scripts, initially with P=19 and M=784931. These named defaults are passed as helper parameters, allowing later configuration without changing the key derivation. btcsuite BuildGCSFilter and NBytes() are reused; existing per-block filter bytes are not combined. Core comparisons are skipped because this is our experimental definition, not BIP158 or Neutrino.

The frozen key definition is:

```text
tag = ASCII("bitcoin-filter-thesis/group-gcs/mainnet/v1") || 0x00
metadata = LE64(maxGroupSize) || LE64(startHeight)
        || LE64(endHeight) || LE64(actualBlockCount)
members = full 32-byte internal/wire-order hashes, in height order
digest = SHA256(tag || metadata || members)
groupKey = digest[0:16]
```

RPC hashes are decoded and all 32 bytes reversed before inclusion. The SHA256 digest is not reversed. P and M are deliberately absent from the key. The derivation validates nonempty groups, maximum size>1, nonnegative consistent bounds, consecutive ascending member heights, inclusive count, maximum count, and valid 32-byte hash hex. It does not verify header linkage or consensus validity.

The public deterministic key allows independent reproduction from headers plus agreed group metadata, but does not authenticate the filter or prove script completeness. Any requested N>1 uses this derivation even for a one-block final group. Partial groups include only actual members, with no padding.

Verified runs: heights 170-175 with N=3 produced filters of 14 and 9 bytes; N=4 produced 17 and 7 bytes. Heights 170-173 with N=3 produced a 14-byte group and a 4-byte experimental one-block final group. These are serialized byte lengths, not performance experiments. The N=1 six-block comparison still reports six MATCH results, and all extraction JSON checksums remain unchanged. No filter files, Bloom filters, concurrency, or performance measurements were added.

## Script Queries

Supply optional repeatable `-query <script-hex>` flags. Hex is decoded into raw script bytes before RPC access; empty, malformed, and odd-length values are rejected. Printed hex is lowercase, and supplied order and duplicates are preserved. Addresses are not accepted.

This actual block-170 output script was verified as a positive fixture:

```bash
member=4104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac
go run . -start 170 -end 170 -group-size 1 -query "$member"
go run . -start 170 -end 175 -group-size 3 -query "$member" -query 51
```

The member returned `MATCH (possibly present)` for block 170 and the experimental group 170-172. The fixed nonmember `51` returned `NO MATCH (absent from filter element set)` for every block 170-175, both N=3 groups, and the one-block final experimental group in range 170-173. These are verified fixtures for these filters, not a guarantee against false positives elsewhere.

Each queried group is reconstructed once from its existing NBytes() serialization using gcs.FromNBytes, then reused for individual Filter.Match calls. Queries never affect construction. Requested N=1 uses basicFilterKey and retains Core comparisons; requested N>1 uses experimentalGroupKey even for one-block partial groups, without Core comparison. MatchAny is not used.

A query MATCH is never proof of transaction membership: an absent script can map to a stored value and produce a false positive. NO MATCH excludes the queried script from this filter's eligible element set, assuming complete, correct construction and the same key/P/M. It does not rule out excluded scripts or assert blockchain-wide absence. No match-triggered block retrieval, membership classification, false-positive measurements, or mini-Neutrino client is implemented. Existing extraction RPC remains unchanged.

## Architecture and Project Structure

Currently, all application logic lives in main.go, including separate RPC-decoding and extracted-data structs, reusable RPC/block-retrieval/writing helpers, and the range loop. go.mod defines the module github.com/phoebeorf/bitcoin-filter-thesis; AGENTS.md records development requirements; .gitignore excludes selected local files and artifacts. README.md and docs/implementation-notes.md provide project and development documentation. Generated datasets live under data/, which remains ignored by Git.

The planned pipeline is: Bitcoin Core RPC -> block extraction -> script elements identified by block and input/output origin -> configurable grouping -> filter construction/querying -> measurements and cost analysis. scriptPubKey bytes, rather than address strings, will be the fundamental representation. Additional packages will be introduced only as needed.

## Milestones

1. Workspace: completed; compile and run a minimal Go application.
2. One-block extraction: completed; block 170 retrieval, input/output extraction, and the separate JSON model are verified.
3. Multiple-block extraction: implemented and verified for the inclusive range 170-175 and the single-height range 170-170; each block is exported separately. Negative starts and reversed ranges are rejected.
4. Block grouping: implemented and verified for N=1, 3, 4, and 10 over heights 170-175 and for a single block with N=3. Zero and negative group sizes are rejected; block boundaries are preserved.
5. Filter construction: Milestones 5A, 5B, and 5C are implemented and tested. N=1 blocks 170-175 match Core byte for byte; N>1 uses our experimental grouped GCS v1 definition, with no standard Core reference.
6. Filter querying: implemented and tested for single and multiple raw scripts in both modes, including experimental partial groups. Actual membership verification and cost measurements remain planned.
7. Neutrino baseline: planned; measure per-block behavior with N = 1.
8. Grouped/hierarchical filtering: planned; document the protocol and evaluate its trade-offs.
9. Experimental evaluation: planned; target approximately 3-6 months of real blocks and export reproducible measurements.

Measurements will cover filter bytes, query time, false positives, block downloads, and total bandwidth. The experimental dataset and historical-data availability still need verification.
