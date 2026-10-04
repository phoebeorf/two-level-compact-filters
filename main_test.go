package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestBasicFilterKey(t *testing.T) {
	key, err := basicFilterKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key[:]); got != "1f1e1d1c1b1a19181716151413121110" {
		t.Fatalf("wrong key byte order: %s", got)
	}
	for _, hash := range []string{"zz" + strings.Repeat("00", 31), "0", "", strings.Repeat("00", 31), strings.Repeat("00", 33)} {
		if _, err := basicFilterKey(hash); err == nil {
			t.Errorf("accepted invalid hash %q", hash)
		}
	}
}

func TestBuildBasicFilterEmpty(t *testing.T) {
	got, err := buildBasicFilter(ExtractedBlock{Hash: strings.Repeat("00", 32)})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0}) {
		t.Fatalf("empty serialization: got %x, want 00", got)
	}
}

func TestBuildBasicFilterOrderAndDuplicates(t *testing.T) {
	build := func(scripts []string) []byte {
		t.Helper()
		var outputs []ExtractedOutput
		for _, script := range scripts {
			outputs = append(outputs, ExtractedOutput{ScriptPubKeyHex: script})
		}
		got, err := buildBasicFilter(ExtractedBlock{Hash: strings.Repeat("01", 32), Transactions: []ExtractedTransaction{{Outputs: outputs}}})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := build([]string{"51", "52", "ab"})
	for _, scripts := range [][]string{{"ab", "51", "52"}, {"52", "51", "AB", "51", "ab"}} {
		if got := build(scripts); !bytes.Equal(got, want) {
			t.Fatalf("order/duplicates changed filter: got %x, want %x", got, want)
		}
	}
}

func TestBuildBasicFilterBIP158GenesisVector(t *testing.T) {
	// Published testnet genesis fixture: bip-0158/testnet-19.json.
	block := ExtractedBlock{
		Hash: "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
		Transactions: []ExtractedTransaction{{
			Inputs:  []ExtractedInput{{Coinbase: true}},
			Outputs: []ExtractedOutput{{ScriptPubKeyHex: "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac"}},
		}},
	}
	got, err := buildBasicFilter(block)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != "019dfca8" {
		t.Fatalf("got %x, want 019dfca8", got)
	}
}

func TestBuildBasicFilterErrors(t *testing.T) {
	for _, block := range []ExtractedBlock{
		{Hash: "zz"},
		{Hash: strings.Repeat("00", 32), Transactions: []ExtractedTransaction{{Inputs: []ExtractedInput{{}}}}},
		{Hash: strings.Repeat("00", 32), Transactions: []ExtractedTransaction{{Outputs: []ExtractedOutput{{ScriptPubKeyHex: "zz"}}}}},
	} {
		if got, err := buildBasicFilter(block); err == nil || got != nil {
			t.Fatalf("expected construction error and no filter, got %x, %v", got, err)
		}
	}
}

func TestCollectBlockBasicElements(t *testing.T) {
	input := func(script string) ExtractedInput {
		return ExtractedInput{Prevout: &ExtractedScript{Hex: script}}
	}
	output := func(script string) ExtractedOutput {
		return ExtractedOutput{ScriptPubKeyHex: script}
	}
	tests := []struct {
		name        string
		inputs      []ExtractedInput
		outputs     []ExtractedOutput
		wantHex     []string
		inputCount  int
		outputCount int
	}{
		{name: "empty input prevout script", inputs: []ExtractedInput{input("")}},
		{name: "empty output script", outputs: []ExtractedOutput{output("")}},
		{name: "OP_RETURN output", outputs: []ExtractedOutput{output("6a01ff")}},
		{name: "OP_RETURN byte later", outputs: []ExtractedOutput{output("016a")}, wantHex: []string{"016a"}, outputCount: 1},
		{name: "OP_RETURN input retained", inputs: []ExtractedInput{input("6a")}, wantHex: []string{"6a"}, inputCount: 1},
		{name: "coinbase without prevout", inputs: []ExtractedInput{{Coinbase: true}}},
		{name: "coinbase ignores supplied script", inputs: []ExtractedInput{{Coinbase: true, Prevout: &ExtractedScript{Hex: "zz"}}}},
		{name: "duplicate inputs", inputs: []ExtractedInput{input("51"), input("51")}, wantHex: []string{"51"}, inputCount: 2},
		{name: "duplicate outputs", outputs: []ExtractedOutput{output("51"), output("51")}, wantHex: []string{"51"}, outputCount: 2},
		{name: "duplicate across sources", inputs: []ExtractedInput{input("51")}, outputs: []ExtractedOutput{output("51")}, wantHex: []string{"51"}, inputCount: 1, outputCount: 1},
		{name: "deduplicate decoded bytes", inputs: []ExtractedInput{input("AB")}, outputs: []ExtractedOutput{output("ab")}, wantHex: []string{"ab"}, inputCount: 1, outputCount: 1},
		{name: "type cannot override bytes", outputs: []ExtractedOutput{{ScriptPubKeyHex: "6a", ScriptType: "pubkey"}, {ScriptPubKeyHex: "51", ScriptType: "nulldata"}}, wantHex: []string{"51"}, outputCount: 1},
		{name: "first seen order and counts", inputs: []ExtractedInput{input("52"), input("51"), input("52")}, outputs: []ExtractedOutput{output("51"), output("53")}, wantHex: []string{"52", "51", "53"}, inputCount: 3, outputCount: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block := ExtractedBlock{Height: 170, Transactions: []ExtractedTransaction{{TXID: "tx", Inputs: tt.inputs, Outputs: tt.outputs}}}
			got, err := collectBlockBasicElements(block)
			if err != nil {
				t.Fatal(err)
			}
			var gotHex []string
			for _, element := range got.Elements {
				if len(element) == 0 {
					t.Fatal("empty element included")
				}
				gotHex = append(gotHex, hex.EncodeToString(element))
			}
			if !reflect.DeepEqual(gotHex, tt.wantHex) || got.InputCount != tt.inputCount || got.OutputCount != tt.outputCount {
				t.Fatalf("got elements %v, counts %d/%d; want %v, counts %d/%d", gotHex, got.InputCount, got.OutputCount, tt.wantHex, tt.inputCount, tt.outputCount)
			}
		})
	}
}

func TestCollectBlockBasicElementsErrors(t *testing.T) {
	tests := []struct {
		name     string
		tx       ExtractedTransaction
		want     string
		hexError bool
	}{
		{name: "missing prevout", tx: ExtractedTransaction{Inputs: []ExtractedInput{{Index: 2}}}, want: "input 2: missing required prevout"},
		{name: "malformed input", tx: ExtractedTransaction{Inputs: []ExtractedInput{{Index: 2, Prevout: &ExtractedScript{Hex: "zz"}}}}, want: "input 2: decode prevout script", hexError: true},
		{name: "malformed output", tx: ExtractedTransaction{Outputs: []ExtractedOutput{{Index: 3, ScriptPubKeyHex: "zz"}}}, want: "output 3: decode script", hexError: true},
		{name: "odd length output", tx: ExtractedTransaction{Outputs: []ExtractedOutput{{Index: 3, ScriptPubKeyHex: "6"}}}, want: "output 3: decode script"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.tx.TXID = "broken-tx"
			block := ExtractedBlock{Height: 170, Transactions: []ExtractedTransaction{
				{Outputs: []ExtractedOutput{{ScriptPubKeyHex: "51"}}},
				tt.tx,
			}}
			got, err := collectBlockBasicElements(block)
			if err == nil || !strings.Contains(err.Error(), "block 170 transaction broken-tx") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected contextual error containing %q, got %v", tt.want, err)
			}
			if len(got.Elements) != 0 || got.InputCount != 0 || got.OutputCount != 0 {
				t.Fatalf("returned partial collection on error: %+v", got)
			}
			if tt.hexError {
				var invalid hex.InvalidByteError
				if !errors.As(err, &invalid) {
					t.Fatalf("hex error was not wrapped: %v", err)
				}
			}
		})
	}
}

func TestCollectGroupBasicElements(t *testing.T) {
	group := BlockGroup{StartHeight: 170, EndHeight: 171, Blocks: []ExtractedBlock{
		{Height: 170, Transactions: []ExtractedTransaction{{
			Inputs:  []ExtractedInput{{Prevout: &ExtractedScript{Hex: "AB"}}},
			Outputs: []ExtractedOutput{{ScriptPubKeyHex: "51"}, {ScriptPubKeyHex: "51"}},
		}}},
		{Height: 171, Transactions: []ExtractedTransaction{{
			Inputs:  []ExtractedInput{{Prevout: &ExtractedScript{Hex: "51"}}},
			Outputs: []ExtractedOutput{{ScriptPubKeyHex: "ab"}, {ScriptPubKeyHex: "52"}},
		}}},
	}}
	got, err := collectGroupBasicElements(group)
	if err != nil {
		t.Fatal(err)
	}
	var gotHex []string
	for _, element := range got.Elements {
		gotHex = append(gotHex, hex.EncodeToString(element))
	}
	if !reflect.DeepEqual(gotHex, []string{"ab", "51", "52"}) || got.InputCount != 2 || got.OutputCount != 4 {
		t.Fatalf("unexpected group collection: %+v, scripts %v", got, gotHex)
	}
	for _, block := range group.Blocks {
		perBlock, err := collectBlockBasicElements(block)
		if err != nil {
			t.Fatal(err)
		}
		singleGroup, err := collectGroupBasicElements(BlockGroup{Blocks: []ExtractedBlock{block}})
		if err != nil || !reflect.DeepEqual(singleGroup, perBlock) {
			t.Fatalf("N=1 differs from per-block collection: %v", err)
		}
	}
}

func TestCollectGroupBasicElementsMissingPrevout(t *testing.T) {
	group := BlockGroup{StartHeight: 170, EndHeight: 171, Blocks: []ExtractedBlock{
		{Height: 170, Transactions: []ExtractedTransaction{{Outputs: []ExtractedOutput{{ScriptPubKeyHex: "51"}}}}},
		{Height: 171, Transactions: []ExtractedTransaction{{TXID: "broken-tx", Inputs: []ExtractedInput{{Index: 2}}}}},
	}}
	got, err := collectGroupBasicElements(group)
	if err == nil || !strings.Contains(err.Error(), "group blocks 170-171") || !strings.Contains(err.Error(), "block 171 transaction broken-tx input 2: missing required prevout") {
		t.Fatalf("expected contextual group error, got %v", err)
	}
	if len(got.Elements) != 0 || got.InputCount != 0 || got.OutputCount != 0 {
		t.Fatalf("returned partial group on error: %+v", got)
	}
}
