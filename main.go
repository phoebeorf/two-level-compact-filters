package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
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

func main() {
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

	body := strings.NewReader(`{"jsonrpc":"1.0","id":"go","method":"getblockhash","params":[170]}`)
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8332/", body)
	if err != nil {
		log.Fatal(err)
	}
	req.SetBasicAuth(username, password)
	req.Header.Set("Content-Type", "application/json")

	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()

	response, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}
	var hashResponse struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
		ID     json.RawMessage `json:"id"`
	}
	err = json.Unmarshal(response, &hashResponse)
	if err != nil {
		log.Fatal(err)
	}
	if len(hashResponse.Error) > 0 && string(hashResponse.Error) != "null" {
		log.Fatalf("getblockhash RPC error: %s", hashResponse.Error)
	}
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("RPC HTTP status: %s", resp.Status)
	}
	var blockHash string
	err = json.Unmarshal(hashResponse.Result, &blockHash)
	if err != nil {
		log.Fatal(err)
	}
	if blockHash == "" {
		log.Fatal("getblockhash returned an empty block hash")
	}

	requestBody, err := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Method  string `json:"method"`
		Params  []any  `json:"params"`
	}{
		JSONRPC: "1.0",
		ID:      "go",
		Method:  "getblock",
		Params:  []any{blockHash, 3},
	})
	if err != nil {
		log.Fatal(err)
	}
	blockReq, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8332/", bytes.NewReader(requestBody))
	if err != nil {
		log.Fatal(err)
	}
	blockReq.SetBasicAuth(username, password)
	blockReq.Header.Set("Content-Type", "application/json")

	blockResp, err := client.Do(blockReq)
	if err != nil {
		log.Fatal(err)
	}
	defer blockResp.Body.Close()
	blockResponseBody, err := io.ReadAll(blockResp.Body)
	if err != nil {
		log.Fatal(err)
	}
	var blockResponse struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
		ID     json.RawMessage `json:"id"`
	}
	err = json.Unmarshal(blockResponseBody, &blockResponse)
	if err != nil {
		log.Fatal(err)
	}
	if len(blockResponse.Error) > 0 && string(blockResponse.Error) != "null" {
		log.Fatalf("getblock RPC error: %s", blockResponse.Error)
	}
	if blockResp.StatusCode != http.StatusOK {
		log.Fatalf("RPC HTTP status: %s", blockResp.Status)
	}
	var block Block
	err = json.Unmarshal(blockResponse.Result, &block)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Block %d\n", block.Height)
	for _, tx := range block.Transactions {
		fmt.Printf("TX %s\n", tx.TXID)
		for index, input := range tx.Inputs {
			if input.Coinbase != nil {
				fmt.Printf("  input %d: coinbase (no previous output)\n", index)
				continue
			}

			fmt.Printf("  input %d: spends %s:%d\n",
				index, input.TXID, input.Vout)
			if input.Prevout == nil {
				fmt.Println("    prevout script: unavailable")
				continue
			}

			fmt.Printf("    prevout script: %s\n",
				input.Prevout.ScriptPubKey.Hex)
		}
		for _, output := range tx.Outputs {
			fmt.Printf("  output %d: %s\n",
				output.Index, output.ScriptPubKey.Hex)
		}
	}

	extractedBlock := extractBlock(block)
	outputPath := filepath.Join("data", "extracted", "block-170.json")
	err = os.MkdirAll(filepath.Dir(outputPath), 0755)
	if err != nil {
		log.Fatal(err)
	}
	file, err := os.Create(outputPath)
	if err != nil {
		log.Fatal(err)
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	encodeErr := encoder.Encode(extractedBlock)
	closeErr := file.Close()
	if encodeErr != nil {
		log.Fatal(encodeErr)
	}
	if closeErr != nil {
		log.Fatal(closeErr)
	}
	fmt.Printf("JSON output: %s\n", outputPath)
}
