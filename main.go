package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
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
	Hash         string        `json:"hash"`
	Height       int           `json:"height"`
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
	Height       int                    `json:"height"`
	Hash         string                 `json:"hash"`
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
	key, err := basicFilterKey(block.Hash)
	if err != nil {
		return nil, err
	}
	filter, err := gcs.BuildGCSFilter(bip158P, bip158M, key, elements.Elements)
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
	var key [gcs.KeySize]byte
	// Require nonempty, ordered members within declared bounds.
	if maxGroupSize <= 1 {
		return key, fmt.Errorf("experimental group-size must be > 1")
	}
	if len(group.Blocks) == 0 {
		return key, fmt.Errorf("group must be nonempty")
	}
	if group.StartHeight < 0 || group.EndHeight < group.StartHeight {
		return key, fmt.Errorf("invalid group bounds %d-%d", group.StartHeight, group.EndHeight)
	}
	if group.Blocks[0].Height != group.StartHeight || group.Blocks[len(group.Blocks)-1].Height != group.EndHeight {
		return key, fmt.Errorf("group bounds disagree with first/last members")
	}
	count := uint64(len(group.Blocks))
	if count != uint64(group.EndHeight)-uint64(group.StartHeight)+1 {
		return key, fmt.Errorf("group count disagrees with inclusive bounds")
	}
	if len(group.Blocks) > maxGroupSize {
		return key, fmt.Errorf("group count %d exceeds maximum %d", count, maxGroupSize)
	}

	// Layout: tag || LE64(N,start,end,count) || internal hashes.
	// P/M remain independent encoding parameters, never key inputs.
	message := []byte(groupDomainV1)
	var metadata [32]byte
	binary.LittleEndian.PutUint64(metadata[0:8], uint64(maxGroupSize))
	binary.LittleEndian.PutUint64(metadata[8:16], uint64(group.StartHeight))
	binary.LittleEndian.PutUint64(metadata[16:24], uint64(group.EndHeight))
	binary.LittleEndian.PutUint64(metadata[24:32], count)
	message = append(message, metadata[:]...)
	for i, block := range group.Blocks {
		if block.Height < group.StartHeight || block.Height > group.EndHeight || uint64(block.Height)-uint64(group.StartHeight) != uint64(i) {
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
	// Union scripts, but retain source occurrence counts.
	var result BasicElements
	seen := make(map[string]bool)
	for _, block := range group.Blocks {
		blockElements, err := collectBlockBasicElements(block)
		if err != nil {
			return BasicElements{}, fmt.Errorf("group blocks %d-%d: %w", group.StartHeight, group.EndHeight, err)
		}
		result.InputCount += blockElements.InputCount
		result.OutputCount += blockElements.OutputCount
		for _, script := range blockElements.Elements {
			key := string(script)
			if !seen[key] {
				seen[key] = true
				result.Elements = append(result.Elements, script)
			}
		}
	}
	return result, nil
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
	path, err = writeCachedBlock(cacheDir, block)
	if err != nil {
		return loadedBlock{}, fmt.Errorf("write cache: %w", err)
	}
	return loadedBlock{Block: block, StaleHash: stale, Path: path}, nil
}

func main() {
	start := flag.Int("start", 170, "First block height (inclusive)")
	end := flag.Int("end", 170, "Last block height (inclusive)")
	groupSize := flag.Int("group-size", 1, "Maximum number of blocks per group")
	cacheDir := flag.String("cache-dir", filepath.Join("data", "extracted"), "Directory for cached extracted blocks")
	refresh := flag.Bool("refresh", false, "Ignore the cache and refetch every block via RPC")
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
	username, password, ok := strings.Cut(strings.TrimSpace(string(cookie)), ":")
	if !ok || username == "" || password == "" {
		log.Fatal("invalid RPC cookie: expected username:password")
	}
	client := http.Client{Timeout: 10 * time.Second}
	var blocks []ExtractedBlock
	fromCache, viaRPC := 0, 0
	loadStart := time.Now()
	for height := *start; height <= *end; height++ {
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
		blocks = append(blocks, loaded.Block)
		if height == *end {
			break
		}
	}
	fmt.Printf("Block loading: %d blocks (%d from cache, %d via RPC) in %s\n",
		len(blocks), fromCache, viaRPC, time.Since(loadStart).Round(time.Millisecond))
	groups := groupBlocks(blocks, *groupSize)
	verificationFailed := false
	for index, group := range groups {
		elements, err := collectGroupBasicElements(group)
		if err != nil {
			if *groupSize == 1 {
				log.Fatalf("block %d: CONSTRUCTION FAILURE: %v", group.StartHeight, err)
			}
			log.Fatalf("group %d: CONSTRUCTION FAILURE: %v", index, err)
		}
		fmt.Printf("Group %d: blocks %d-%d\n", index, group.StartHeight, group.EndHeight)
		fmt.Printf("  input elements: %d (eligible occurrences)\n", elements.InputCount)
		fmt.Printf("  output elements: %d (eligible occurrences)\n", elements.OutputCount)
		var filter []byte
		if *groupSize > 1 {
			// Even one-block partial groups remain experimental.
			filter, err = buildGroupedFilter(group, *groupSize, elements.Elements, bip158P, bip158M)
			if err != nil {
				log.Fatalf("group %d: CONSTRUCTION FAILURE: %v", index, err)
			}
			fmt.Printf("  unique elements: %d\n", len(elements.Elements))
			fmt.Printf("  serialized filter bytes: %d\n", len(filter))
			fmt.Println("  construction: experimental grouped GCS v1")
		} else {
			fmt.Printf("  total elements: %d (unique scripts)\n", len(elements.Elements))
			// N=1 preserves the Core-compatible BIP158 baseline.
			filter, err = buildBasicFilter(group.Blocks[0])
			if err != nil {
				log.Fatalf("block %d: CONSTRUCTION FAILURE: %v", group.StartHeight, err)
			}
		}
		if len(queries) > 0 {
			// Query keys follow requested N, including partial groups.
			var key [gcs.KeySize]byte
			if *groupSize == 1 {
				key, err = basicFilterKey(group.Blocks[0].Hash)
			} else {
				key, err = experimentalGroupKey(group, *groupSize)
			}
			if err != nil {
				log.Fatalf("group %d: CONSTRUCTION FAILURE: %v", index, err)
			}
			results, err := matchQueries(filter, key, queries, bip158P, bip158M)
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
		if *groupSize > 1 {
			continue
		}
		block := group.Blocks[0]
		reference, err := getBasicFilter(&client, username, password, block.Hash)
		if err != nil {
			fmt.Printf("block %d: REFERENCE UNAVAILABLE: %v\n", block.Height, err)
			verificationFailed = true
			continue
		}
		if !bytes.Equal(filter, reference) {
			fmt.Printf("block %d: MISMATCH (ours: %x, Core: %x)\n", block.Height, filter, reference)
			verificationFailed = true
			continue
		}
		fmt.Printf("block %d: MATCH\n", block.Height)
	}
	if verificationFailed {
		log.Fatal("reference verification failed: one or more references unavailable or mismatched")
	}
}
