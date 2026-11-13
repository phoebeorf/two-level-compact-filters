package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcutil/gcs"
)

const (
	// BIP158 Rice bits and inverse false-positive target.
	bip158P = 19
	bip158M = 784931
	// Our experimental namespace; not BIP158 or Neutrino.
	groupDomainV1 = "bitcoin-filter-thesis/group-gcs/mainnet/v1\x00"
)

// RPC models decode Bitcoin Core's response fields.
type Block struct {
	Hash   string `json:"hash"`
	Height int    `json:"height"`
	// Full serialized size including witness data, as reported by getblock.
	Size         int           `json:"size"`
	Transactions []Transaction `json:"tx"`
}

type Transaction struct {
	TXID    string   `json:"txid"`
	Inputs  []Input  `json:"vin"`
	Outputs []Output `json:"vout"`
}

type Input struct {
	Coinbase *string `json:"coinbase"`
	TXID     string  `json:"txid"`
	Vout     int     `json:"vout"`
	Prevout  *struct {
		ScriptPubKey struct {
			Hex  string `json:"hex"`
			Type string `json:"type"`
		} `json:"scriptPubKey"`
	} `json:"prevout"`
}

type Output struct {
	Index        int `json:"n"`
	ScriptPubKey struct {
		Hex  string `json:"hex"`
		Type string `json:"type"`
	} `json:"scriptPubKey"`
}

// Thesis models preserve provenance independently of RPC layout.
type ExtractedBlock struct {
	Height int    `json:"height"`
	Hash   string `json:"hash"`
	// Serialized block size in bytes. Older cache files lack the field and
	// decode as 0, meaning "unknown"; they remain valid for filter work.
	Size         int                    `json:"size"`
	Transactions []ExtractedTransaction `json:"transactions"`
}

type ExtractedTransaction struct {
	TXID    string            `json:"txid"`
	Inputs  []ExtractedInput  `json:"inputs"`
	Outputs []ExtractedOutput `json:"outputs"`
}

type ExtractedInput struct {
	Index        int     `json:"index"`
	Coinbase     bool    `json:"coinbase"`
	PreviousTXID *string `json:"previous_txid"`
	PreviousVout *int    `json:"previous_vout"`
	// Nil preserves unavailable data, not empty scripts.
	Prevout *ExtractedScript `json:"prevout"`
}

type ExtractedScript struct {
	Hex  string `json:"script_pub_key_hex"`
	Type string `json:"script_type,omitempty"`
}

type ExtractedOutput struct {
	Index           int    `json:"index"`
	ScriptPubKeyHex string `json:"script_pub_key_hex"`
	ScriptType      string `json:"script_type,omitempty"`
}

type BlockGroup struct {
	StartHeight int
	EndHeight   int
	Blocks      []ExtractedBlock
}

type BasicElements struct {
	Elements    [][]byte
	InputCount  int
	OutputCount int
}

// blockID is the part of a block that group-key-v1 depends on.
type blockID struct {
	Height int
	Hash   string
}

// compactBlock is all the streaming path keeps of a loaded block: its
// identity, size, transaction count and deduplicated Basic elements.
type compactBlock struct {
	Height   int
	Hash     string
	Size     int
	TxCount  int
	Elements BasicElements
}

type compactGroup struct {
	StartHeight int
	EndHeight   int
	Blocks      []compactBlock
}

func (g compactGroup) ids() []blockID {
	ids := make([]blockID, len(g.Blocks))
	for i, block := range g.Blocks {
		ids[i] = blockID{Height: block.Height, Hash: block.Hash}
	}
	return ids
}

func compactBlockOf(block ExtractedBlock) (compactBlock, error) {
	elements, err := collectBlockBasicElements(block)
	if err != nil {
		return compactBlock{}, err
	}
	return compactBlock{
		Height:   block.Height,
		Hash:     block.Hash,
		Size:     block.Size,
		TxCount:  len(block.Transactions),
		Elements: elements,
	}, nil
}

// groupAccumulator releases each group as soon as it is complete: after size
// blocks, or at the last requested height for a smaller final group. It
// yields the same groups as groupBlocks does for the whole range.
type groupAccumulator struct {
	size   int
	end    int
	blocks []compactBlock
}

// bounds returns the first and last height of the group that the block at
// height belongs to, before that block is added; used to label errors.
func (a *groupAccumulator) bounds(height int) (int, int) {
	start := height
	if len(a.blocks) > 0 {
		start = a.blocks[0].Height
	}
	last := start + a.size - 1
	if last > a.end {
		last = a.end
	}
	return start, last
}

func (a *groupAccumulator) add(block compactBlock) (compactGroup, bool) {
	a.blocks = append(a.blocks, block)
	if len(a.blocks) < a.size && block.Height != a.end {
		return compactGroup{}, false
	}
	group := compactGroup{StartHeight: a.blocks[0].Height, EndHeight: block.Height, Blocks: a.blocks}
	a.blocks = nil
	return group, true
}

func decodeQueryHex(value string) ([]byte, error) {
	query, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode query hex: %w", err)
	}
	if len(query) == 0 {
		return nil, fmt.Errorf("query hex must be nonempty")
	}
	return query, nil
}

func matchQueries(serialized []byte, key [gcs.KeySize]byte, queries [][]byte, p uint8, m uint64) ([]bool, error) {
	for i, query := range queries {
		if len(query) == 0 {
			return nil, fmt.Errorf("query %d must be nonempty", i)
		}
	}
	// Reconstruct once; queries never alter the constructed set.
	filter, err := gcs.FromNBytes(p, m, serialized)
	if err != nil {
		return nil, fmt.Errorf("reconstruct query filter: %w", err)
	}
	results := make([]bool, len(queries))
	for i, query := range queries {
		// Positive matches are possibilities, never membership proofs.
		results[i], err = filter.Match(key, query)
		if err != nil {
			return nil, fmt.Errorf("match query %d: %w", i, err)
		}
	}
	return results, nil
}

func basicFilterKey(blockHash string) ([gcs.KeySize]byte, error) {
	var key [gcs.KeySize]byte
	hash, err := hex.DecodeString(blockHash)
	if err != nil {
		return key, fmt.Errorf("decode block hash: %w", err)
	}
	if len(hash) != 32 {
		return key, fmt.Errorf("block hash must contain 32 bytes, got %d", len(hash))
	}
	// Reverse RPC display bytes into Core's internal order.
	for i, j := 0, len(hash)-1; i < j; i, j = i+1, j-1 {
		hash[i], hash[j] = hash[j], hash[i]
	}
	copy(key[:], hash[:gcs.KeySize])
	return key, nil
}

func buildBasicFilter(block ExtractedBlock) ([]byte, error) {
	elements, err := collectBlockBasicElements(block)
	if err != nil {
		return nil, fmt.Errorf("collect Basic elements: %w", err)
	}
	return buildBasicFilterFromElements(block.Hash, elements.Elements)
}

// buildBasicFilterFromElements builds the standard BIP158 Basic filter from
// elements already collected with collectBlockBasicElements.
func buildBasicFilterFromElements(blockHash string, elements [][]byte) ([]byte, error) {
	key, err := basicFilterKey(blockHash)
	if err != nil {
		return nil, err
	}
	filter, err := gcs.BuildGCSFilter(bip158P, bip158M, key, elements)
	if err != nil {
		return nil, fmt.Errorf("build Basic GCS: %w", err)
	}
	// NBytes includes CompactSize count, without extra parameters.
	serialized, err := filter.NBytes()
	if err != nil {
		return nil, fmt.Errorf("serialize Basic GCS: %w", err)
	}
	return serialized, nil
}

func experimentalGroupKey(group BlockGroup, maxGroupSize int) ([gcs.KeySize]byte, error) {
	members := make([]blockID, len(group.Blocks))
	for i, block := range group.Blocks {
		members[i] = blockID{Height: block.Height, Hash: block.Hash}
	}
	return experimentalGroupKeyFor(group.StartHeight, group.EndHeight, members, maxGroupSize)
}

func experimentalGroupKeyFor(startHeight, endHeight int, members []blockID, maxGroupSize int) ([gcs.KeySize]byte, error) {
	var key [gcs.KeySize]byte
	// Require nonempty, ordered members within declared bounds.
	if maxGroupSize <= 1 {
		return key, fmt.Errorf("experimental group-size must be > 1")
	}
	if len(members) == 0 {
		return key, fmt.Errorf("group must be nonempty")
	}
	if startHeight < 0 || endHeight < startHeight {
		return key, fmt.Errorf("invalid group bounds %d-%d", startHeight, endHeight)
	}
	if members[0].Height != startHeight || members[len(members)-1].Height != endHeight {
		return key, fmt.Errorf("group bounds disagree with first/last members")
	}
	count := uint64(len(members))
	if count != uint64(endHeight)-uint64(startHeight)+1 {
		return key, fmt.Errorf("group count disagrees with inclusive bounds")
	}
	if len(members) > maxGroupSize {
		return key, fmt.Errorf("group count %d exceeds maximum %d", count, maxGroupSize)
	}

	// Layout: tag || LE64(N,start,end,count) || internal hashes.
	// P/M remain independent encoding parameters, never key inputs.
	message := []byte(groupDomainV1)
	var metadata [32]byte
	binary.LittleEndian.PutUint64(metadata[0:8], uint64(maxGroupSize))
	binary.LittleEndian.PutUint64(metadata[8:16], uint64(startHeight))
	binary.LittleEndian.PutUint64(metadata[16:24], uint64(endHeight))
	binary.LittleEndian.PutUint64(metadata[24:32], count)
	message = append(message, metadata[:]...)
	for i, block := range members {
		if block.Height < startHeight || block.Height > endHeight || uint64(block.Height)-uint64(startHeight) != uint64(i) {
			return key, fmt.Errorf("group member %d: heights must be consecutive and ascending", i)
		}
		hash, err := hex.DecodeString(block.Hash)
		if err != nil {
			return key, fmt.Errorf("group member %d block %d: decode hash: %w", i, block.Height, err)
		}
		if len(hash) != 32 {
			return key, fmt.Errorf("group member %d block %d: hash must contain 32 bytes", i, block.Height)
		}
		// Full member hashes use Core's internal/wire order.
		for i, j := 0, len(hash)-1; i < j; i, j = i+1, j-1 {
			hash[i], hash[j] = hash[j], hash[i]
		}
		message = append(message, hash...)
	}
	// Public inputs ensure reproducibility, not filter authentication.
	digest := sha256.Sum256(message)
	// Digest bytes are not RPC hashes; never reverse.
	copy(key[:], digest[:gcs.KeySize])
	return key, nil
}

// Elements must come from collectGroupBasicElements's deduplicated union.
func buildGroupedFilter(group BlockGroup, maxGroupSize int, elements [][]byte, p uint8, m uint64) ([]byte, error) {
	key, err := experimentalGroupKey(group, maxGroupSize)
	if err != nil {
		return nil, err
	}
	return buildGroupedFilterWithKey(key, elements, p, m)
}

func buildGroupedFilterFor(startHeight, endHeight int, members []blockID, maxGroupSize int, elements [][]byte, p uint8, m uint64) ([]byte, error) {
	key, err := experimentalGroupKeyFor(startHeight, endHeight, members, maxGroupSize)
	if err != nil {
		return nil, err
	}
	return buildGroupedFilterWithKey(key, elements, p, m)
}

func buildGroupedFilterWithKey(key [gcs.KeySize]byte, elements [][]byte, p uint8, m uint64) ([]byte, error) {
	filter, err := gcs.BuildGCSFilter(p, m, key, elements)
	if err != nil {
		return nil, fmt.Errorf("build experimental grouped GCS: %w", err)
	}
	// Same count-prefixed serialization, different experimental key semantics.
	serialized, err := filter.NBytes()
	if err != nil {
		return nil, fmt.Errorf("serialize experimental grouped GCS: %w", err)
	}
	return serialized, nil
}

func getBasicFilter(client *http.Client, username, password, blockHash string) ([]byte, error) {
	result, err := callRPC(client, username, password, "getblockfilter", []any{blockHash, "basic"})
	if err != nil {
		return nil, err
	}
	// Compare serialized filters, never the separate filter header.
	var response struct {
		Filter string `json:"filter"`
	}
	if err := json.Unmarshal(result, &response); err != nil {
		return nil, fmt.Errorf("decode reference filter response: %w", err)
	}
	if response.Filter == "" {
		return nil, fmt.Errorf("reference filter is missing or empty")
	}
	filter, err := hex.DecodeString(response.Filter)
	if err != nil {
		return nil, fmt.Errorf("decode reference filter hex: %w", err)
	}
	return filter, nil
}

func collectBlockBasicElements(block ExtractedBlock) (BasicElements, error) {
	var result BasicElements
	seen := make(map[string]bool)
	for _, tx := range block.Transactions {
		// Spent-output scripts identify input-side wallet relevance.
		for _, input := range tx.Inputs {
			// Coinbase creates coins; it spends no previous output.
			if input.Coinbase {
				continue
			}
			if input.Prevout == nil {
				return BasicElements{}, fmt.Errorf("block %d transaction %s input %d: missing required prevout", block.Height, tx.TXID, input.Index)
			}
			// Filters hash script bytes, not hexadecimal text.
			script, err := hex.DecodeString(input.Prevout.Hex)
			if err != nil {
				return BasicElements{}, fmt.Errorf("block %d transaction %s input %d: decode prevout script: %w", block.Height, tx.TXID, input.Index, err)
			}
			if len(script) == 0 {
				continue
			}
			result.InputCount++
			// Raw-byte equality removes duplicates across both sources.
			key := string(script)
			if !seen[key] {
				seen[key] = true
				result.Elements = append(result.Elements, script)
			}
		}
		// New output scripts identify output-side wallet relevance.
		for _, output := range tx.Outputs {
			script, err := hex.DecodeString(output.ScriptPubKeyHex)
			if err != nil {
				return BasicElements{}, fmt.Errorf("block %d transaction %s output %d: decode script: %w", block.Height, tx.TXID, output.Index, err)
			}
			// Skip empties; OP_RETURN exclusions avoid circular commitments.
			if len(script) == 0 || script[0] == 0x6a {
				continue
			}
			result.OutputCount++
			key := string(script)
			if !seen[key] {
				seen[key] = true
				result.Elements = append(result.Elements, script)
			}
		}
	}
	return result, nil
}

func collectGroupBasicElements(group BlockGroup) (BasicElements, error) {
	parts := make([]BasicElements, 0, len(group.Blocks))
	for _, block := range group.Blocks {
		blockElements, err := collectBlockBasicElements(block)
		if err != nil {
			return BasicElements{}, fmt.Errorf("group blocks %d-%d: %w", group.StartHeight, group.EndHeight, err)
		}
		parts = append(parts, blockElements)
	}
	return unionBasicElements(parts), nil
}

// unionBasicElements merges per-block element sets in block order, keeping
// the first occurrence of each script and summing the occurrence counts.
func unionBasicElements(parts []BasicElements) BasicElements {
	var result BasicElements
	seen := make(map[string]bool)
	for _, part := range parts {
		result.InputCount += part.InputCount
		result.OutputCount += part.OutputCount
		for _, script := range part.Elements {
			key := string(script)
			if !seen[key] {
				seen[key] = true
				result.Elements = append(result.Elements, script)
			}
		}
	}
	return result
}

func compactGroupElements(group compactGroup) BasicElements {
	parts := make([]BasicElements, len(group.Blocks))
	for i, block := range group.Blocks {
		parts[i] = block.Elements
	}
	return unionBasicElements(parts)
}

func groupBlocks(blocks []ExtractedBlock, groupSize int) []BlockGroup {
	// Slice existing order; allow a smaller final group.
	var groups []BlockGroup
	for i := 0; i < len(blocks); {
		count := len(blocks) - i
		if count > groupSize {
			count = groupSize
		}
		j := i + count
		groups = append(groups, BlockGroup{
			StartHeight: blocks[i].Height,
			EndHeight:   blocks[j-1].Height,
			Blocks:      blocks[i:j],
		})
		i = j
	}
	return groups
}

func extractBlock(block Block) ExtractedBlock {
	extracted := ExtractedBlock{
		Height:       block.Height,
		Hash:         block.Hash,
		Size:         block.Size,
		Transactions: make([]ExtractedTransaction, len(block.Transactions)),
	}
	for txIndex, tx := range block.Transactions {
		extractedTX := ExtractedTransaction{
			TXID:    tx.TXID,
			Inputs:  make([]ExtractedInput, len(tx.Inputs)),
			Outputs: make([]ExtractedOutput, len(tx.Outputs)),
		}
		for inputIndex, input := range tx.Inputs {
			extractedInput := ExtractedInput{
				Index:    inputIndex,
				Coinbase: input.Coinbase != nil,
			}
			if !extractedInput.Coinbase {
				// Outpoints preserve valid index zero through pointers.
				extractedInput.PreviousTXID = &input.TXID
				extractedInput.PreviousVout = &input.Vout
				if input.Prevout != nil {
					// Copy Core's spent script; preserve missing prevouts.
					extractedInput.Prevout = &ExtractedScript{
						Hex:  input.Prevout.ScriptPubKey.Hex,
						Type: input.Prevout.ScriptPubKey.Type,
					}
				}
			}
			extractedTX.Inputs[inputIndex] = extractedInput
		}
		for outputIndex, output := range tx.Outputs {
			extractedTX.Outputs[outputIndex] = ExtractedOutput{
				Index:           output.Index,
				ScriptPubKeyHex: output.ScriptPubKey.Hex,
				ScriptType:      output.ScriptPubKey.Type,
			}
		}
		extracted.Transactions[txIndex] = extractedTX
	}
	return extracted
}

func callRPC(client *http.Client, username, password, method string, params []any) (json.RawMessage, error) {
	requestBody, err := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Method  string `json:"method"`
		Params  []any  `json:"params"`
	}{
		JSONRPC: "1.0",
		ID:      "go",
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, fmt.Errorf("encode %s request: %w", method, err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8332/", bytes.NewReader(requestBody))
	if err != nil {
		return nil, fmt.Errorf("create %s request: %w", method, err)
	}
	// Cookie credentials authenticate local RPC through Basic Auth.
	req.SetBasicAuth(username, password)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send %s request: %w", method, err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", method, err)
	}
	var response struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
		ID     json.RawMessage `json:"id"`
	}
	err = json.Unmarshal(responseBody, &response)
	if err != nil {
		return nil, fmt.Errorf("decode %s response (HTTP %s): %w", method, resp.Status, err)
	}
	if len(response.Error) > 0 && string(response.Error) != "null" {
		return nil, fmt.Errorf("%s RPC error: %s", method, response.Error)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s HTTP status: %s", method, resp.Status)
	}
	if len(response.Result) == 0 || string(response.Result) == "null" {
		return nil, fmt.Errorf("%s returned no result", method)
	}
	return response.Result, nil
}

// getBlockHash is cheap; it decides whether a cached block is still current.
func getBlockHash(client *http.Client, username, password string, height int) (string, error) {
	hashResult, err := callRPC(client, username, password, "getblockhash", []any{height})
	if err != nil {
		return "", fmt.Errorf("get hash at height %d: %w", height, err)
	}
	var blockHash string
	if err := json.Unmarshal(hashResult, &blockHash); err != nil {
		return "", fmt.Errorf("decode hash at height %d: %w", height, err)
	}
	if blockHash == "" {
		return "", fmt.Errorf("getblockhash returned an empty hash at height %d", height)
	}
	return blockHash, nil
}

func getBlock(client *http.Client, username, password string, height int, blockHash string) (Block, error) {
	// Verbosity 3 includes spent-output (prevout) data.
	blockResult, err := callRPC(client, username, password, "getblock", []any{blockHash, 3})
	if err != nil {
		return Block{}, fmt.Errorf("get block at height %d: %w", height, err)
	}
	var block Block
	if err := json.Unmarshal(blockResult, &block); err != nil {
		return Block{}, fmt.Errorf("decode block at height %d: %w", height, err)
	}
	if block.Height != height || block.Hash != blockHash {
		return Block{}, fmt.Errorf("block at height %d returned mismatched height/hash: %d/%s", height, block.Height, block.Hash)
	}
	return block, nil
}

func cachePath(cacheDir string, height int) string {
	return filepath.Join(cacheDir, fmt.Sprintf("block-%d.json.gz", height))
}

// readCachedBlock reports found=false only when the file does not exist.
// Any unreadable or implausible file is an error naming that file.
func readCachedBlock(path string, height int) (ExtractedBlock, bool, error) {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return ExtractedBlock{}, false, nil
	}
	if err != nil {
		return ExtractedBlock{}, false, fmt.Errorf("open cache file %s: %w", path, err)
	}
	defer file.Close()

	corrupt := func(reason string, err error) error {
		if err != nil {
			reason = fmt.Sprintf("%s: %v", reason, err)
		}
		return fmt.Errorf("corrupt cache file %s: %s (delete it or rerun with -refresh)", path, reason)
	}
	reader, err := gzip.NewReader(file)
	if err != nil {
		return ExtractedBlock{}, false, corrupt("invalid gzip", err)
	}
	defer reader.Close()
	// Reading to EOF makes gzip verify its checksum, catching truncation.
	data, err := io.ReadAll(reader)
	if err != nil {
		return ExtractedBlock{}, false, corrupt("invalid gzip", err)
	}
	var block ExtractedBlock
	// Unmarshal also rejects any non-whitespace data after the JSON value.
	if err := json.Unmarshal(data, &block); err != nil {
		return ExtractedBlock{}, false, corrupt("invalid JSON", err)
	}
	if block.Height != height {
		return ExtractedBlock{}, false, corrupt(fmt.Sprintf("contains height %d, expected %d", block.Height, height), nil)
	}
	if block.Hash == "" {
		return ExtractedBlock{}, false, corrupt("empty block hash", nil)
	}
	// Every real block has at least its coinbase transaction.
	if len(block.Transactions) == 0 {
		return ExtractedBlock{}, false, corrupt("no transactions", nil)
	}
	return block, true, nil
}

// writeCachedBlock writes atomically: temp file in the same directory, then
// rename. A crash leaves either the old file or the new one, never half of one.
// The directory must already exist.
func writeCachedBlock(cacheDir string, block ExtractedBlock) (string, error) {
	finalPath := cachePath(cacheDir, block.Height)
	// Leading dot and .tmp- suffix: leftovers never look like cache entries.
	tmp, err := os.CreateTemp(cacheDir, fmt.Sprintf(".block-%d.json.gz.tmp-*", block.Height))
	if err != nil {
		return "", fmt.Errorf("create temp file for %s: %w", finalPath, err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		// On any failure, clean up; after Rename the temp name is gone.
		if !renamed {
			tmp.Close()
			os.Remove(tmpPath)
		}
	}()

	gz := gzip.NewWriter(tmp)
	if err := json.NewEncoder(gz).Encode(block); err != nil {
		return "", fmt.Errorf("encode %s: %w", tmpPath, err)
	}
	// Close flushes the remaining compressed data and the gzip checksum.
	if err := gz.Close(); err != nil {
		return "", fmt.Errorf("compress %s: %w", tmpPath, err)
	}
	// CreateTemp uses 0600; cache files are ordinary readable data.
	if err := tmp.Chmod(0644); err != nil {
		return "", fmt.Errorf("chmod %s: %w", tmpPath, err)
	}
	// Sync forces the bytes to disk before the rename makes them visible.
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("sync %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return "", fmt.Errorf("rename %s to %s: %w", tmpPath, finalPath, err)
	}
	renamed = true
	return finalPath, nil
}

type loadedBlock struct {
	Block     ExtractedBlock
	FromCache bool
	// StaleHash: a cache file existed but held another hash (e.g. reorg).
	StaleHash bool
	Path      string
}

// loadBlock uses the cache when it holds the expected hash; otherwise it
// calls fetch and rewrites the cache file. fetch is a parameter so tests
// can replace Bitcoin Core with a fake.
func loadBlock(cacheDir string, height int, hash string, refresh bool, fetch func(hash string) (ExtractedBlock, error)) (loadedBlock, error) {
	path := cachePath(cacheDir, height)
	stale := false
	if !refresh {
		cached, found, err := readCachedBlock(path, height)
		if err != nil {
			return loadedBlock{}, err
		}
		if found && cached.Hash == hash {
			return loadedBlock{Block: cached, FromCache: true, Path: path}, nil
		}
		stale = found
	}
	block, err := fetch(hash)
	if err != nil {
		return loadedBlock{}, err
	}
	if block.Height != height || block.Hash != hash {
		return loadedBlock{}, fmt.Errorf("fetched block %d/%s, expected %d/%s", block.Height, block.Hash, height, hash)
	}
	// New cache files must always record the block size; pruned blocks
	// cannot be fetched again later to fill it in.
	if block.Size <= 0 {
		return loadedBlock{}, fmt.Errorf("fetched block %d has no valid size (%d); not writing it to the cache", height, block.Size)
	}
	path, err = writeCachedBlock(cacheDir, block)
	if err != nil {
		return loadedBlock{}, fmt.Errorf("write cache: %w", err)
	}
	return loadedBlock{Block: block, StaleHash: stale, Path: path}, nil
}

// loadCachedOnly reads a block for -offline: from its cache file only, with
// no RPC. The hash comes from the file; readCachedBlock checks the height.
func loadCachedOnly(cacheDir string, height int) (ExtractedBlock, error) {
	path := cachePath(cacheDir, height)
	block, found, err := readCachedBlock(path, height)
	if err != nil {
		return ExtractedBlock{}, err
	}
	if !found {
		return ExtractedBlock{}, fmt.Errorf("block %d is not in the cache (%s); -offline cannot fetch it", height, path)
	}
	return block, nil
}

// filterParams returns the GCS parameters for the requested group size.
// N=1 always uses the BIP158 Basic values, so the Core comparison stays
// meaningful; -group-p and -group-m apply only to experimental groups.
func filterParams(groupSize, groupP int, groupM uint64, groupParamsSet bool) (uint8, uint64, error) {
	if groupSize == 1 {
		if groupParamsSet {
			return 0, 0, fmt.Errorf("-group-p and -group-m apply only to -group-size > 1; N=1 always uses BIP158 P=%d, M=%d", bip158P, bip158M)
		}
		return bip158P, bip158M, nil
	}
	if groupP < 1 || groupP > 32 {
		return 0, 0, fmt.Errorf("group-p must be between 1 and 32, got %d", groupP)
	}
	if groupM == 0 {
		return 0, 0, fmt.Errorf("group-m must be > 0")
	}
	return uint8(groupP), groupM, nil
}

// buildGroupFilter builds a group's top-level filter: the standard BIP158
// Basic filter for N=1, the experimental grouped filter with p and m otherwise.
func buildGroupFilter(group compactGroup, groupSize int, elements [][]byte, p uint8, m uint64) ([]byte, error) {
	if groupSize == 1 {
		return buildBasicFilterFromElements(group.Blocks[0].Hash, elements)
	}
	return buildGroupedFilterFor(group.StartHeight, group.EndHeight, group.ids(), groupSize, elements, p, m)
}

var csvHeader = []string{"group_size", "p", "m", "group_index", "start_height", "end_height",
	"blocks", "transactions", "input_occurrences", "output_occurrences", "unique_elements",
	"filter_bytes", "block_bytes"}

type groupCSV struct {
	file   *os.File
	writer *csv.Writer
}

// createCSV creates a new CSV file and writes its header. An existing file
// is never overwritten.
func createCSV(path string, header []string) (*groupCSV, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return nil, fmt.Errorf("create CSV %s: %w", path, err)
	}
	c := &groupCSV{file: file, writer: csv.NewWriter(file)}
	if err := c.writer.Write(header); err != nil {
		file.Close()
		return nil, fmt.Errorf("write CSV header %s: %w", path, err)
	}
	return c, nil
}

func createGroupCSV(path string) (*groupCSV, error) {
	return createCSV(path, csvHeader)
}

func (c *groupCSV) write(row []string) error {
	return c.writer.Write(row)
}

func (c *groupCSV) close() error {
	c.writer.Flush()
	if err := c.writer.Error(); err != nil {
		c.file.Close()
		return err
	}
	return c.file.Close()
}

// csvRow returns one group's CSV fields and how many of its blocks have no
// recorded size (older cache files); those count as 0 in block_bytes.
func csvRow(groupSize int, p uint8, m uint64, index int, group compactGroup, elements BasicElements, filterBytes int) ([]string, int) {
	transactions, blockBytes, unsized := 0, 0, 0
	for _, block := range group.Blocks {
		transactions += block.TxCount
		blockBytes += block.Size
		if block.Size <= 0 {
			unsized++
		}
	}
	return []string{
		strconv.Itoa(groupSize), strconv.Itoa(int(p)), strconv.FormatUint(m, 10), strconv.Itoa(index),
		strconv.Itoa(group.StartHeight), strconv.Itoa(group.EndHeight), strconv.Itoa(len(group.Blocks)),
		strconv.Itoa(transactions), strconv.Itoa(elements.InputCount), strconv.Itoa(elements.OutputCount),
		strconv.Itoa(len(elements.Elements)), strconv.Itoa(filterBytes), strconv.Itoa(blockBytes),
	}, unsized
}

// querySet is one client profile: a named set of distinct script elements.
type querySet struct {
	Name     string
	Elements [][]byte
}

// parseQuerySets reads a JSON array of {"name", "elements"} objects. Duplicate
// elements within a set are removed in first-occurrence order; an empty set,
// invalid hex, or an empty or repeated name is an error.
func parseQuerySets(data []byte) ([]querySet, error) {
	var raw []struct {
		Name     string   `json:"name"`
		Elements []string `json:"elements"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode query sets: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("decode query sets: unexpected data after the JSON array")
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("query sets file contains no sets")
	}
	names := make(map[string]bool)
	sets := make([]querySet, 0, len(raw))
	for i, entry := range raw {
		if entry.Name == "" {
			return nil, fmt.Errorf("query set %d has an empty name", i)
		}
		if names[entry.Name] {
			return nil, fmt.Errorf("query set name %q appears more than once", entry.Name)
		}
		names[entry.Name] = true
		if len(entry.Elements) == 0 {
			return nil, fmt.Errorf("query set %q is empty", entry.Name)
		}
		set := querySet{Name: entry.Name}
		seen := make(map[string]bool)
		for j, value := range entry.Elements {
			element, err := decodeQueryHex(value)
			if err != nil {
				return nil, fmt.Errorf("query set %q element %d: %w", entry.Name, j, err)
			}
			if !seen[string(element)] {
				seen[string(element)] = true
				set.Elements = append(set.Elements, element)
			}
		}
		sets = append(sets, set)
	}
	return sets, nil
}

// buildElementIndex maps each queried script to the query sets containing it,
// so ground truth needs one lookup per block element, not one per set.
func buildElementIndex(sets []querySet) map[string][]int {
	index := make(map[string][]int)
	for i, set := range sets {
		for _, element := range set.Elements {
			index[string(element)] = append(index[string(element)], i)
		}
	}
	return index
}

// relevantSets reports, from a block's exact element set, which query sets
// have at least one element in the block.
func relevantSets(index map[string][]int, elements [][]byte, setCount int) []bool {
	relevant := make([]bool, setCount)
	for _, element := range elements {
		for _, i := range index[string(element)] {
			relevant[i] = true
		}
	}
	return relevant
}

// filterMatchAny applies a whole query set to one filter with gcs MatchAny,
// except where MatchAny would choose HashMatchAny for a filter whose value
// range N*M exceeds 32 bits: HashMatchAny truncates values to 32 bits there,
// which can add false positives, so ZipMatchAny is used instead.
func filterMatchAny(filter *gcs.Filter, m uint64, key [gcs.KeySize]byte, set [][]byte) (bool, error) {
	n := uint64(filter.N())
	if len(set) >= int(filter.N()/2) && m > 0 && n > math.MaxUint32/m {
		return filter.ZipMatchAny(key, set)
	}
	return filter.MatchAny(key, set)
}

// blockOutcome is one block's filter result and ground truth for one query set.
type blockOutcome struct {
	Height      int
	Size        int
	FilterBytes int
	Candidate   bool // block filter matched; ignored when level 2 did not run
	Relevant    bool // ground truth from the exact element set
}

// setStats accumulates the Section 4.6 quantities for one query set.
type setStats struct {
	Name                                 string
	W                                    int
	B, G, GPlus, QG, QB                  int
	CGroup, CLevel2, CFilterBaseline     int64
	RelevantGroups, FPG                  int
	RelevantBlocks, CandidateBlocks, FPB int
	CBlocksTrue, CBlocksFalse            int64
	QueryLevel1, QueryLevel2             time.Duration
}

// addGroup classifies one group's results for this set. grouped is false for
// the N=1 baseline, where every block filter is queried directly. Correct
// filters have no false negatives, so a relevant block that is not a
// candidate, or a relevant group whose filter did not match, is an error.
func (s *setStats) addGroup(grouped bool, groupFilterBytes int, groupPositive bool, blocks []blockOutcome) error {
	level2 := !grouped || groupPositive
	relevantGroup := false
	var blockFilterBytes int64
	for _, block := range blocks {
		blockFilterBytes += int64(block.FilterBytes)
		if block.Relevant {
			relevantGroup = true
		}
	}
	s.B += len(blocks)
	s.CFilterBaseline += blockFilterBytes
	if grouped {
		s.G++
		s.QG++
		s.CGroup += int64(groupFilterBytes)
		if relevantGroup {
			s.RelevantGroups++
		}
		if groupPositive {
			s.GPlus++
			if !relevantGroup {
				s.FPG++
			}
		} else if relevantGroup {
			return fmt.Errorf("query set %q: group %d-%d contains a relevant block but its group filter did not match",
				s.Name, blocks[0].Height, blocks[len(blocks)-1].Height)
		}
	}
	if level2 {
		s.QB += len(blocks)
		s.CLevel2 += blockFilterBytes
	}
	for _, block := range blocks {
		candidate := level2 && block.Candidate
		if block.Relevant {
			s.RelevantBlocks++
			if !candidate {
				return fmt.Errorf("query set %q: block %d is relevant but was not a candidate", s.Name, block.Height)
			}
		}
		if !candidate {
			continue
		}
		if block.Size <= 0 {
			return fmt.Errorf("query set %q: candidate block %d has no recorded size", s.Name, block.Height)
		}
		s.CandidateBlocks++
		if block.Relevant {
			s.CBlocksTrue += int64(block.Size)
		} else {
			s.FPB++
			s.CBlocksFalse += int64(block.Size)
		}
	}
	return nil
}

// row returns this set's results CSV fields; r_G is empty when there are no groups (N=1).
func (s *setStats) row(groupSize int, p uint8, m uint64, start, end int) []string {
	rG := ""
	if s.G > 0 {
		rG = strconv.FormatFloat(float64(s.GPlus)/float64(s.G), 'g', -1, 64)
	}
	cFilter := s.CGroup + s.CLevel2
	cComm := cFilter + s.CBlocksTrue + s.CBlocksFalse
	i := strconv.Itoa
	i64 := func(v int64) string { return strconv.FormatInt(v, 10) }
	return []string{i(groupSize), i(int(p)), strconv.FormatUint(m, 10), i(start), i(end), s.Name, i(s.W),
		i(s.B), i(s.G), i(s.GPlus), rG, i(s.QG), i(s.QB), i64(s.CGroup), i64(s.CLevel2), i64(cFilter),
		i64(s.CFilterBaseline), i(s.RelevantGroups), i(s.FPG), i(s.RelevantBlocks), i(s.CandidateBlocks),
		i(s.FPB), i64(s.CBlocksTrue), i64(s.CBlocksFalse), i64(cComm),
		i64(s.QueryLevel1.Nanoseconds()), i64(s.QueryLevel2.Nanoseconds())}
}

func main() {
	start := flag.Int("start", 170, "First block height (inclusive)")
	end := flag.Int("end", 170, "Last block height (inclusive)")
	groupSize := flag.Int("group-size", 1, "Maximum number of blocks per group")
	cacheDir := flag.String("cache-dir", filepath.Join("data", "extracted"), "Directory for cached extracted blocks")
	refresh := flag.Bool("refresh", false, "Ignore the cache and refetch every block via RPC")
	offline := flag.Bool("offline", false, "Read every block from the cache only: no cookie, no RPC, no Core verification")
	groupP := flag.Int("group-p", bip158P, "Golomb-Rice parameter P for group filters (N>1 only)")
	groupM := flag.Uint64("group-m", bip158M, "False-positive parameter M for group filters (N>1 only)")
	csvPath := flag.String("csv", "", "Write one CSV row per group to this new file")
	querySetsPath := flag.String("query-sets", "", "JSON file of named query sets (client profiles) for two-level evaluation")
	resultsPath := flag.String("results-csv", "", "Write one CSV row per query set to this new file (needs -query-sets)")
	profilesPath := flag.String("generate-profiles", "", "Generate the Section 6.4 client profiles for -start..-end into this new JSON file (-offline only)")
	manifestPath := flag.String("profiles-manifest", "", "Write a CSV manifest of the generated profiles to this new file")
	profileSeed := flag.Uint64("profile-seed", 20261112, "Base seed for -generate-profiles")
	groupParams := flag.String("group-params", "", "Comma-separated P:M pairs for group filters, evaluated in one pass (N>1, needs -query-sets)")
	timingRepeats := flag.Int("timing-repeats", 1, "Timed repetitions of construction and queries per group (needs -query-sets)")
	timingWarmup := flag.Int("timing-warmup", 0, "Untimed warm-up repetitions per group (needs -query-sets)")
	runManifestPath := flag.String("run-manifest", "", "Write a JSON record of this run to this new file (needs -query-sets and -core-version)")
	coreVersion := flag.String("core-version", "", "Bitcoin Core version recorded in -run-manifest")
	allowDirty := flag.Bool("allow-dirty", false, "Allow -run-manifest with a binary built from a modified tree or without VCS information")
	var queries [][]byte
	flag.Func("query", "Script hex to query (repeatable)", func(value string) error {
		query, err := decodeQueryHex(value)
		if err != nil {
			return err
		}
		queries = append(queries, query)
		return nil
	})
	flag.Parse()
	startedAt := time.Now().UTC()
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments; use -start and -end")
	}
	if *start < 0 {
		log.Fatal("start must be >= 0")
	}
	if *end < *start {
		log.Fatal("end must be >= start")
	}
	if *groupSize <= 0 {
		log.Fatal("group-size must be > 0")
	}
	if *cacheDir == "" {
		log.Fatal("cache-dir must be nonempty")
	}
	if *offline && *refresh {
		log.Fatal("-refresh needs Bitcoin Core and cannot be combined with -offline")
	}
	if *profilesPath != "" || *manifestPath != "" {
		otherModes := len(queries) > 0 || *querySetsPath != "" || *csvPath != "" || *resultsPath != ""
		if err := checkProfileFlags(*profilesPath, *offline, otherModes); err != nil {
			log.Fatal(err)
		}
		if err := runProfileGeneration(*cacheDir, *start, *end, *profileSeed, *profilesPath, *manifestPath); err != nil {
			log.Fatal(err)
		}
		return
	}
	groupParamsSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "group-p" || f.Name == "group-m" {
			groupParamsSet = true
		}
	})
	configs, err := resolveFilterConfigs(*groupSize, *groupP, *groupM, groupParamsSet, *groupParams)
	if err != nil {
		log.Fatal(err)
	}
	p, m := configs[0].P, configs[0].M
	if *querySetsPath != "" && len(queries) > 0 {
		log.Fatal("-query-sets cannot be combined with -query")
	}
	if *resultsPath != "" && *querySetsPath == "" {
		log.Fatal("-results-csv needs -query-sets")
	}
	if *querySetsPath == "" && (*groupParams != "" || *timingRepeats != 1 || *timingWarmup != 0 || *runManifestPath != "") {
		log.Fatal("-group-params, -timing-repeats, -timing-warmup and -run-manifest need -query-sets")
	}
	var facts buildFacts
	if *runManifestPath != "" {
		if *coreVersion == "" {
			log.Fatal("-run-manifest needs -core-version")
		}
		if err := ensureAbsent(*runManifestPath); err != nil {
			log.Fatal(err)
		}
		info, _ := debug.ReadBuildInfo()
		facts = buildFactsFrom(info)
		if err := checkBuildFacts(facts, *allowDirty); err != nil {
			log.Fatal(err)
		}
	}
	var sets []querySet
	var exp *experiment
	var querySetsHash string
	if *querySetsPath != "" {
		data, err := os.ReadFile(*querySetsPath)
		if err != nil {
			log.Fatal(err)
		}
		if sets, err = parseQuerySets(data); err != nil {
			log.Fatal(err)
		}
		querySetsHash = sha256Hex(data)
		if exp, err = newExperiment(*groupSize, configs, sets, *timingWarmup, *timingRepeats); err != nil {
			log.Fatal(err)
		}
	}
	var table *groupCSV
	if *csvPath != "" {
		if table, err = createGroupCSV(*csvPath); err != nil {
			log.Fatal(err)
		}
	}
	var resultsTable *groupCSV
	if *resultsPath != "" {
		if resultsTable, err = createCSV(*resultsPath, resultsHeader); err != nil {
			log.Fatal(err)
		}
	}
	mode := "online"
	if *offline {
		mode = "offline"
	}
	if len(configs) == 1 {
		fmt.Printf("Run: N=%d start=%d end=%d P=%d M=%d mode=%s\n", *groupSize, *start, *end, p, m, mode)
	} else {
		fmt.Printf("Run: N=%d start=%d end=%d params=%s mode=%s\n", *groupSize, *start, *end, formatConfigs(configs), mode)
	}

	var client http.Client
	var username, password string
	if !*offline {
		if err := os.MkdirAll(*cacheDir, 0755); err != nil {
			log.Fatalf("create cache directory: %v", err)
		}
		home, err := os.UserHomeDir()
		if err != nil {
			log.Fatal(err)
		}
		cookie, err := os.ReadFile(filepath.Join(home, ".bitcoin", ".cookie"))
		if err != nil {
			log.Fatal(err)
		}
		var ok bool
		username, password, ok = strings.Cut(strings.TrimSpace(string(cookie)), ":")
		if !ok || username == "" || password == "" {
			log.Fatal("invalid RPC cookie: expected username:password")
		}
		client = http.Client{Timeout: 10 * time.Second}
	}
	verificationFailed := false
	var buildTime time.Duration
	builtCount, unsizedBlocks := 0, 0
	// processExperimentGroup evaluates one group with -query-sets: every
	// configuration and set, with timing repetitions, in the experiment.
	processExperimentGroup := func(index int, group compactGroup) {
		result, err := exp.evaluateGroup(group)
		if err != nil {
			log.Fatalf("group %d: QUERY SET FAILURE: %v", index, err)
		}
		elements := result.Elements
		fmt.Printf("Group %d: blocks %d-%d\n", index, group.StartHeight, group.EndHeight)
		fmt.Printf("  input elements: %d (eligible occurrences)\n", elements.InputCount)
		fmt.Printf("  output elements: %d (eligible occurrences)\n", elements.OutputCount)
		if *groupSize > 1 {
			fmt.Printf("  unique elements: %d\n", len(elements.Elements))
			for c, config := range configs {
				if len(configs) == 1 {
					fmt.Printf("  serialized filter bytes: %d\n", len(result.Filters[c]))
				} else {
					fmt.Printf("  serialized filter bytes (P=%d M=%d): %d\n", config.P, config.M, len(result.Filters[c]))
				}
			}
			fmt.Println("  construction: experimental grouped GCS v1")
		} else {
			fmt.Printf("  total elements: %d (unique scripts)\n", len(elements.Elements))
		}
		builtCount += len(result.Filters)
		if table != nil {
			for c, config := range configs {
				row, unsized := csvRow(*groupSize, config.P, config.M, index, group, elements, len(result.Filters[c]))
				if c == 0 {
					unsizedBlocks += unsized
				}
				if err := table.write(row); err != nil {
					log.Fatalf("group %d: CSV FAILURE: %v", index, err)
				}
			}
		}
		if *groupSize > 1 || *offline {
			return
		}
		block := group.Blocks[0]
		reference, err := getBasicFilter(&client, username, password, block.Hash)
		if err != nil {
			fmt.Printf("block %d: REFERENCE UNAVAILABLE: %v\n", block.Height, err)
			verificationFailed = true
			return
		}
		if !bytes.Equal(result.Filters[0], reference) {
			fmt.Printf("block %d: MISMATCH (ours: %x, Core: %x)\n", block.Height, result.Filters[0], reference)
			verificationFailed = true
			return
		}
		fmt.Printf("block %d: MATCH\n", block.Height)
	}
	// processGroup is the former per-group loop body; continue became return.
	processGroup := func(index int, group compactGroup) {
		if exp != nil {
			processExperimentGroup(index, group)
			return
		}
		elements := compactGroupElements(group)
		fmt.Printf("Group %d: blocks %d-%d\n", index, group.StartHeight, group.EndHeight)
		fmt.Printf("  input elements: %d (eligible occurrences)\n", elements.InputCount)
		fmt.Printf("  output elements: %d (eligible occurrences)\n", elements.OutputCount)
		var filter []byte
		var err error
		if *groupSize > 1 {
			// Even one-block partial groups remain experimental.
			buildStart := time.Now()
			filter, err = buildGroupFilter(group, *groupSize, elements.Elements, p, m)
			buildTime += time.Since(buildStart)
			if err != nil {
				log.Fatalf("group %d: CONSTRUCTION FAILURE: %v", index, err)
			}
			fmt.Printf("  unique elements: %d\n", len(elements.Elements))
			fmt.Printf("  serialized filter bytes: %d\n", len(filter))
			fmt.Println("  construction: experimental grouped GCS v1")
		} else {
			fmt.Printf("  total elements: %d (unique scripts)\n", len(elements.Elements))
			// N=1 preserves the Core-compatible BIP158 baseline, built from
			// the elements already collected for this block.
			buildStart := time.Now()
			filter, err = buildGroupFilter(group, *groupSize, elements.Elements, p, m)
			buildTime += time.Since(buildStart)
			if err != nil {
				log.Fatalf("block %d: CONSTRUCTION FAILURE: %v", group.StartHeight, err)
			}
		}
		builtCount++
		if table != nil {
			row, unsized := csvRow(*groupSize, p, m, index, group, elements, len(filter))
			unsizedBlocks += unsized
			if err := table.write(row); err != nil {
				log.Fatalf("group %d: CSV FAILURE: %v", index, err)
			}
		}
		if len(queries) > 0 {
			// Query keys follow requested N, including partial groups.
			var key [gcs.KeySize]byte
			if *groupSize == 1 {
				key, err = basicFilterKey(group.Blocks[0].Hash)
			} else {
				key, err = experimentalGroupKeyFor(group.StartHeight, group.EndHeight, group.ids(), *groupSize)
			}
			if err != nil {
				log.Fatalf("group %d: CONSTRUCTION FAILURE: %v", index, err)
			}
			results, err := matchQueries(filter, key, queries, p, m)
			if err != nil {
				log.Fatalf("group %d: QUERY FAILURE: %v", index, err)
			}
			for i, matched := range results {
				status := "NO MATCH (absent from filter element set)"
				if matched {
					status = "MATCH (possibly present)"
				}
				fmt.Printf("  query %x: %s\n", queries[i], status)
			}
		}
		// Core has no reference for our grouped construction.
		// Offline runs skip the Core comparison; reported once at the end.
		if *groupSize > 1 || *offline {
			return
		}
		block := group.Blocks[0]
		reference, err := getBasicFilter(&client, username, password, block.Hash)
		if err != nil {
			fmt.Printf("block %d: REFERENCE UNAVAILABLE: %v\n", block.Height, err)
			verificationFailed = true
			return
		}
		if !bytes.Equal(filter, reference) {
			fmt.Printf("block %d: MISMATCH (ours: %x, Core: %x)\n", block.Height, filter, reference)
			verificationFailed = true
			return
		}
		fmt.Printf("block %d: MATCH\n", block.Height)
	}

	acc := groupAccumulator{size: *groupSize, end: *end}
	groupIndex, loadedCount, fromCache, viaRPC := 0, 0, 0, 0
	var loadTime time.Duration
	for height := *start; height <= *end; height++ {
		blockStart := time.Now()
		var block ExtractedBlock
		if *offline {
			block, err = loadCachedOnly(*cacheDir, height)
			if err != nil {
				log.Fatalf("load block %d: %v", height, err)
			}
			fromCache++
			fmt.Printf("block %d: cache\n", height)
		} else {
			hash, err := getBlockHash(&client, username, password, height)
			if err != nil {
				log.Fatalf("load block %d: %v", height, err)
			}
			// Called by loadBlock only on a cache miss, stale hash, or -refresh.
			fetch := func(hash string) (ExtractedBlock, error) {
				block, err := getBlock(&client, username, password, height, hash)
				if err != nil {
					return ExtractedBlock{}, err
				}
				return extractBlock(block), nil
			}
			loaded, err := loadBlock(*cacheDir, height, hash, *refresh, fetch)
			if err != nil {
				log.Fatalf("load block %d: %v", height, err)
			}
			if loaded.FromCache {
				fromCache++
				fmt.Printf("block %d: cache\n", height)
			} else {
				viaRPC++
				if loaded.StaleHash {
					fmt.Printf("block %d: cached hash differs, refetched\n", height)
				}
				fmt.Printf("block %d: RPC -> %s\n", height, loaded.Path)
			}
			block = loaded.Block
		}
		loadedCount++
		loadTime += time.Since(blockStart)
		// Keep only identity, size, transaction count and elements; the
		// transactions themselves are not retained past this point.
		compact, err := compactBlockOf(block)
		if err != nil {
			groupStart, groupEnd := acc.bounds(height)
			err = fmt.Errorf("group blocks %d-%d: %w", groupStart, groupEnd, err)
			if *groupSize == 1 {
				log.Fatalf("block %d: CONSTRUCTION FAILURE: %v", groupStart, err)
			}
			log.Fatalf("group %d: CONSTRUCTION FAILURE: %v", groupIndex, err)
		}
		if group, ready := acc.add(compact); ready {
			processGroup(groupIndex, group)
			groupIndex++
		}
		if height == *end {
			break
		}
	}
	fmt.Printf("Block loading: %d blocks (%d from cache, %d via RPC) in %s\n",
		loadedCount, fromCache, viaRPC, loadTime.Round(time.Millisecond))
	var timing runTiming
	if exp != nil {
		timing = exp.finish()
		buildTime = timing.ConstructGroup
		if *groupSize == 1 {
			buildTime = timing.ConstructBlock
		}
	}
	fmt.Printf("Filter construction: %s (%d filters)\n", buildTime.Round(time.Millisecond), builtCount)
	if *offline && *groupSize == 1 {
		fmt.Println("reference verification skipped (offline)")
	}
	if table != nil {
		if err := table.close(); err != nil {
			log.Fatalf("close CSV %s: %v", *csvPath, err)
		}
		if unsizedBlocks > 0 {
			fmt.Printf("warning: %d blocks have no recorded size; block_bytes counts them as 0\n", unsizedBlocks)
		}
	}
	if exp != nil {
		suffix := ""
		if timing.Repeats > 1 || timing.Warmup > 0 {
			suffix = fmt.Sprintf(" (medians of %d repetitions after %d warm-up)", timing.Repeats, timing.Warmup)
		}
		fmt.Printf("Query-set timing: group filter construction %s, block filter construction %s, level-1 queries %s, level-2 queries %s%s\n",
			timing.ConstructGroup.Round(time.Millisecond), timing.ConstructBlock.Round(time.Millisecond),
			timing.Level1.Round(time.Millisecond), timing.Level2.Round(time.Millisecond), suffix)
		for c, config := range configs {
			for s := range sets {
				st := &exp.stats[c][s]
				label := st.Name
				if len(configs) > 1 {
					label = fmt.Sprintf("%s [P=%d M=%d]", st.Name, config.P, config.M)
				}
				fmt.Printf("set %s: w=%d relevant_blocks=%d candidate_blocks=%d FP_B=%d G_plus=%d FP_G=%d C_comm=%d\n",
					label, st.W, st.RelevantBlocks, st.CandidateBlocks, st.FPB, st.GPlus, st.FPG,
					st.CGroup+st.CLevel2+st.CBlocksTrue+st.CBlocksFalse)
				if resultsTable != nil {
					if err := resultsTable.write(resultsRow(st, *groupSize, config.P, config.M, *start, *end, timing)); err != nil {
						log.Fatalf("results CSV: %v", err)
					}
				}
			}
		}
		if resultsTable != nil {
			if err := resultsTable.close(); err != nil {
				log.Fatalf("close results CSV %s: %v", *resultsPath, err)
			}
		}
		if *runManifestPath != "" {
			manifest := runManifest{Commit: facts.Revision, VCSModified: facts.Modified, AllowDirty: *allowDirty,
				GoVersion: facts.GoVersion, BtcutilVersion: facts.BtcutilVersion, CoreVersion: *coreVersion,
				Hardware: readHardwareFacts(), Args: os.Args[1:], StartHeight: *start, EndHeight: *end,
				GroupSize: *groupSize, FilterParams: configs, TimingWarmup: *timingWarmup, TimingRepeats: *timingRepeats,
				QuerySets: *querySetsPath, QuerySetsSHA256: querySetsHash,
				StartedAt: startedAt.Format(time.RFC3339), FinishedAt: time.Now().UTC().Format(time.RFC3339)}
			if err := writeRunManifest(*runManifestPath, manifest); err != nil {
				log.Fatal(err)
			}
		}
	}
	if verificationFailed {
		log.Fatal("reference verification failed: one or more references unavailable or mismatched")
	}
}
