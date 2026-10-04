package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcutil/gcs"
)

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
	Index        int              `json:"index"`
	Coinbase     bool             `json:"coinbase"`
	PreviousTXID *string          `json:"previous_txid"`
	PreviousVout *int             `json:"previous_vout"`
	Prevout      *ExtractedScript `json:"prevout"`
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

func basicFilterKey(blockHash string) ([gcs.KeySize]byte, error) {
	var key [gcs.KeySize]byte
	hash, err := hex.DecodeString(blockHash)
	if err != nil {
		return key, fmt.Errorf("decode block hash: %w", err)
	}
	if len(hash) != 32 {
		return key, fmt.Errorf("block hash must contain 32 bytes, got %d", len(hash))
	}
	// RPC displays the hash in reverse order relative to Core's internal bytes.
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
	filter, err := gcs.BuildGCSFilter(19, 784931, key, elements.Elements)
	if err != nil {
		return nil, fmt.Errorf("build Basic GCS: %w", err)
	}
	serialized, err := filter.NBytes()
	if err != nil {
		return nil, fmt.Errorf("serialize Basic GCS: %w", err)
	}
	return serialized, nil
}

func getBasicFilter(client *http.Client, username, password, blockHash string) ([]byte, error) {
	result, err := callRPC(client, username, password, "getblockfilter", []any{blockHash, "basic"})
	if err != nil {
		return nil, err
	}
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
		for _, input := range tx.Inputs {
			if input.Coinbase {
				continue
			}
			if input.Prevout == nil {
				return BasicElements{}, fmt.Errorf("block %d transaction %s input %d: missing required prevout", block.Height, tx.TXID, input.Index)
			}
			script, err := hex.DecodeString(input.Prevout.Hex)
			if err != nil {
				return BasicElements{}, fmt.Errorf("block %d transaction %s input %d: decode prevout script: %w", block.Height, tx.TXID, input.Index, err)
			}
			if len(script) == 0 {
				continue
			}
			result.InputCount++
			key := string(script)
			if !seen[key] {
				seen[key] = true
				result.Elements = append(result.Elements, script)
			}
		}
		for _, output := range tx.Outputs {
			script, err := hex.DecodeString(output.ScriptPubKeyHex)
			if err != nil {
				return BasicElements{}, fmt.Errorf("block %d transaction %s output %d: decode script: %w", block.Height, tx.TXID, output.Index, err)
			}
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
				extractedInput.PreviousTXID = &input.TXID
				extractedInput.PreviousVout = &input.Vout
				if input.Prevout != nil {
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

func getBlock(client *http.Client, username, password string, height int) (Block, error) {
	hashResult, err := callRPC(client, username, password, "getblockhash", []any{height})
	if err != nil {
		return Block{}, fmt.Errorf("get hash at height %d: %w", height, err)
	}
	var blockHash string
	if err := json.Unmarshal(hashResult, &blockHash); err != nil {
		return Block{}, fmt.Errorf("decode hash at height %d: %w", height, err)
	}
	if blockHash == "" {
		return Block{}, fmt.Errorf("getblockhash returned an empty hash at height %d", height)
	}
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

func writeExtractedBlock(block ExtractedBlock) (string, error) {
	outputPath := filepath.Join("data", "extracted", fmt.Sprintf("block-%d.json", block.Height))
	err := os.MkdirAll(filepath.Dir(outputPath), 0755)
	if err != nil {
		return "", fmt.Errorf("create output directory: %w", err)
	}
	file, err := os.Create(outputPath)
	if err != nil {
		return "", fmt.Errorf("create %s: %w", outputPath, err)
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	encodeErr := encoder.Encode(block)
	closeErr := file.Close()
	if encodeErr != nil {
		return "", fmt.Errorf("encode %s: %w", outputPath, encodeErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close %s: %w", outputPath, closeErr)
	}
	return outputPath, nil
}

func main() {
	start := flag.Int("start", 170, "First block height (inclusive)")
	end := flag.Int("end", 170, "Last block height (inclusive)")
	groupSize := flag.Int("group-size", 1, "Maximum number of blocks per group")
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
	for height := *start; height <= *end; height++ {
		block, err := getBlock(&client, username, password, height)
		if err != nil {
			log.Fatalf("extract block %d: %v", height, err)
		}
		extracted := extractBlock(block)
		outputPath, err := writeExtractedBlock(extracted)
		if err != nil {
			log.Fatalf("extract block %d: %v", height, err)
		}
		blocks = append(blocks, extracted)
		fmt.Printf("Extracted block %d -> %s\n", height, outputPath)
		if height == *end {
			break
		}
	}
	groups := groupBlocks(blocks, *groupSize)
	verificationFailed := false
	for index, group := range groups {
		elements, err := collectGroupBasicElements(group)
		if err != nil {
			if *groupSize == 1 {
				log.Fatalf("block %d: CONSTRUCTION FAILURE: %v", group.StartHeight, err)
			}
			log.Fatalf("collect group %d: %v", index, err)
		}
		fmt.Printf("Group %d: blocks %d-%d\n", index, group.StartHeight, group.EndHeight)
		fmt.Printf("  input elements: %d (eligible occurrences)\n", elements.InputCount)
		fmt.Printf("  output elements: %d (eligible occurrences)\n", elements.OutputCount)
		fmt.Printf("  total elements: %d (unique scripts)\n", len(elements.Elements))
		if *groupSize > 1 {
			fmt.Println("Grouped GCS construction is not yet defined; no grouped filter constructed.")
			continue
		}
		block := group.Blocks[0]
		filter, err := buildBasicFilter(block)
		if err != nil {
			log.Fatalf("block %d: CONSTRUCTION FAILURE: %v", block.Height, err)
		}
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
