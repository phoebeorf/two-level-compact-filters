package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/gcs"
)

func TestDecodeQueryHex(t *testing.T) {
	for _, value := range []string{"", "zz", "5", " 51", "0x51"} {
		t.Run("invalid "+value, func(t *testing.T) {
			if _, err := decodeQueryHex(value); err == nil {
				t.Fatalf("accepted invalid query %q", value)
			}
		})
	}
	query, err := decodeQueryHex("AbCD")
	if err != nil || hex.EncodeToString(query) != "abcd" {
		t.Fatalf("unexpected decoded query %x: %v", query, err)
	}
}

func TestRepeatableQueryFlag(t *testing.T) {
	flags := flag.NewFlagSet("queries", flag.ContinueOnError)
	var queries [][]byte
	flags.Func("query", "script hex", func(value string) error {
		query, err := decodeQueryHex(value)
		if err != nil {
			return err
		}
		queries = append(queries, query)
		return nil
	})
	if err := flags.Parse([]string{"-query", "AB", "-query", "51", "-query", "ab"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(queries, [][]byte{{0xab}, {0x51}, {0xab}}) {
		t.Fatalf("query order or duplicates changed: %x", queries)
	}
}

func TestMatchQueries(t *testing.T) {
	for _, mode := range []string{"standard", "grouped", "one-block partial"} {
		t.Run(mode, func(t *testing.T) {
			group := groupKeyFixture()
			group.Blocks[0].Transactions = []ExtractedTransaction{{
				Inputs:  []ExtractedInput{{Prevout: &ExtractedScript{Hex: "52"}}},
				Outputs: []ExtractedOutput{{ScriptPubKeyHex: "51"}, {ScriptPubKeyHex: "51"}},
			}}
			if mode != "grouped" {
				group.Blocks = group.Blocks[:1]
				group.EndHeight = group.StartHeight
			}
			elements, err := collectGroupBasicElements(group)
			if err != nil {
				t.Fatal(err)
			}
			var serialized []byte
			if mode == "standard" {
				serialized, err = buildBasicFilter(group.Blocks[0])
			} else {
				serialized, err = buildGroupedFilter(group, 3, elements.Elements, bip158P, bip158M)
			}
			if err != nil {
				t.Fatal(err)
			}
			key, err := basicFilterKey(group.Blocks[0].Hash)
			if mode != "standard" {
				key, err = experimentalGroupKey(group, 3)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := append([]byte(nil), serialized...)
			cases := []struct {
				name    string
				queries [][]byte
				want    []bool
			}{
				{"output", [][]byte{{0x51}}, []bool{true}},
				{"input", [][]byte{{0x52}}, []bool{true}},
				{"duplicate", [][]byte{{0x51}, {0x51}}, []bool{true, true}},
				{"nonmember", [][]byte{{0x53}}, []bool{false}},
				{"mixed", [][]byte{{0x53}, {0x52}, {0x54}, {0x51}}, []bool{false, true, false, true}},
				{"no members", [][]byte{{0x53}, {0x54}}, []bool{false, false}},
			}
			for _, test := range cases {
				t.Run(test.name, func(t *testing.T) {
					got, err := matchQueries(serialized, key, test.queries, bip158P, bip158M)
					if err != nil || !reflect.DeepEqual(got, test.want) {
						t.Fatalf("got %v, error %v; want %v", got, err, test.want)
					}
				})
			}
			if !bytes.Equal(before, serialized) {
				t.Fatal("queries altered serialized filter")
			}
			if _, err := matchQueries(serialized, key, [][]byte{nil}, bip158P, bip158M); err == nil {
				t.Fatal("accepted empty raw query")
			}
			if _, err := matchQueries(nil, key, [][]byte{{0x51}}, bip158P, bip158M); err == nil {
				t.Fatal("accepted missing serialization")
			}
			got, err := matchQueries([]byte{0}, key, [][]byte{{0x51}}, bip158P, bip158M)
			if err != nil || !reflect.DeepEqual(got, []bool{false}) {
				t.Fatalf("empty filter: got %v, error %v", got, err)
			}
		})
	}
}

func groupKeyFixture() BlockGroup {
	return BlockGroup{StartHeight: 170, EndHeight: 171, Blocks: []ExtractedBlock{
		{Height: 170, Hash: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"},
		{Height: 171, Hash: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"},
	}}
}

func TestExperimentalGroupKeyVector(t *testing.T) {
	// Expected digest independently calculated using OpenSSL SHA256.
	group := groupKeyFixture()
	key, err := experimentalGroupKey(group, 3)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key[:]); got != "edb5075ea3ea6d19b7b2cb09eb2e3623" {
		t.Fatalf("frozen-layout key: got %s", got)
	}
	again, err := experimentalGroupKey(group, 3)
	if err != nil || again != key {
		t.Fatalf("nondeterministic key: %x, %v", again, err)
	}
	for _, change := range []string{"member hash", "maximum N", "bounds", "member hash order"} {
		t.Run(change, func(t *testing.T) {
			modified := groupKeyFixture()
			n := 3
			switch change {
			case "member hash":
				modified.Blocks[0].Hash = "ff" + modified.Blocks[0].Hash[2:]
			case "maximum N":
				n = 4
			case "bounds":
				modified.StartHeight++
				modified.EndHeight++
				for i := range modified.Blocks {
					modified.Blocks[i].Height++
				}
			case "member hash order":
				modified.Blocks[0].Hash, modified.Blocks[1].Hash = modified.Blocks[1].Hash, modified.Blocks[0].Hash
			}
			got, err := experimentalGroupKey(modified, n)
			if err != nil || got == key {
				t.Fatalf("change did not produce a new valid key: %x, %v", got, err)
			}
		})
	}
}

func TestExperimentalGroupKeyValidation(t *testing.T) {
	for _, name := range []string{"empty", "N one", "N zero", "N negative", "too many", "negative bounds", "reversed bounds", "wrong start", "wrong end", "wrong count", "gap", "duplicate", "reversed members", "malformed hash", "short hash", "long hash"} {
		t.Run(name, func(t *testing.T) {
			group := groupKeyFixture()
			n := 3
			switch name {
			case "empty":
				group.Blocks = nil
			case "N one":
				n = 1
			case "N zero":
				n = 0
			case "N negative":
				n = -1
			case "too many":
				n = 2
				group.EndHeight = 172
				group.Blocks = append(group.Blocks, ExtractedBlock{Height: 172, Hash: group.Blocks[0].Hash})
			case "negative bounds":
				group.StartHeight = -1
			case "reversed bounds":
				group.EndHeight = 169
			case "wrong start":
				group.StartHeight--
			case "wrong end":
				group.EndHeight++
			case "wrong count":
				group.EndHeight = 172
				group.Blocks[1].Height = 172
			case "gap", "duplicate":
				group.EndHeight = 172
				middle := 172
				if name == "duplicate" {
					middle = 170
				}
				group.Blocks[1].Height = middle
				group.Blocks = append(group.Blocks, ExtractedBlock{Height: 172, Hash: group.Blocks[0].Hash})
			case "reversed members":
				group.Blocks[0], group.Blocks[1] = group.Blocks[1], group.Blocks[0]
			case "malformed hash":
				group.Blocks[1].Hash = "zz" + group.Blocks[1].Hash[2:]
			case "short hash":
				group.Blocks[1].Hash = group.Blocks[1].Hash[2:]
			case "long hash":
				group.Blocks[1].Hash += "00"
			}
			key, err := experimentalGroupKey(group, n)
			if err == nil || key != [16]byte{} {
				t.Fatalf("expected validation error and no key, got %x, %v", key, err)
			}
		})
	}
}

func TestGroupedFilterOrderIndependence(t *testing.T) {
	group := groupKeyFixture()
	group.Blocks[0].Transactions = []ExtractedTransaction{{Outputs: []ExtractedOutput{
		{ScriptPubKeyHex: "51"}, {ScriptPubKeyHex: "52"}, {ScriptPubKeyHex: "ab"},
	}}}
	elements, err := collectGroupBasicElements(group)
	if err != nil {
		t.Fatal(err)
	}
	want, err := buildGroupedFilter(group, 3, elements.Elements, bip158P, bip158M)
	if err != nil {
		t.Fatal(err)
	}
	permuted := [][]byte{elements.Elements[2], elements.Elements[0], elements.Elements[1]}
	got, err := buildGroupedFilter(group, 3, permuted, bip158P, bip158M)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("element order changed filter: %x versus %x, %v", got, want, err)
	}
	if got, err := buildGroupedFilter(group, 3, permuted, 33, bip158M); err == nil || got != nil {
		t.Fatalf("expected parameter construction error: %x, %v", got, err)
	}
}

func TestExperimentalOneBlockPartialGroup(t *testing.T) {
	group := groupKeyFixture()
	group.Blocks = group.Blocks[:1]
	group.EndHeight = group.StartHeight
	experimental, err := experimentalGroupKey(group, 3)
	if err != nil {
		t.Fatal(err)
	}
	standard, err := basicFilterKey(group.Blocks[0].Hash)
	if err != nil || experimental == standard {
		t.Fatalf("partial group must use experimental key: %x, %x, %v", experimental, standard, err)
	}
	filter, err := buildGroupedFilter(group, 3, nil, bip158P, bip158M)
	if err != nil || !bytes.Equal(filter, []byte{0}) {
		t.Fatalf("empty partial-group filter: %x, %v", filter, err)
	}
	if filter, err := buildGroupedFilter(group, 1, nil, bip158P, bip158M); err == nil || filter != nil {
		t.Fatalf("accepted standard N in grouped helper: %x, %v", filter, err)
	}
}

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

var (
	cacheHashA = strings.Repeat("aa", 32)
	cacheHashB = strings.Repeat("bb", 32)
)

// One coinbase input (nil outpoint/prevout) and one normal input (vout 0).
func cacheFixtureBlock(height int, hash string) ExtractedBlock {
	previousTXID := strings.Repeat("cd", 32)
	previousVout := 0
	return ExtractedBlock{
		Height: height,
		Hash:   hash,
		Size:   1234,
		Transactions: []ExtractedTransaction{
			{
				TXID:    strings.Repeat("01", 32),
				Inputs:  []ExtractedInput{{Index: 0, Coinbase: true}},
				Outputs: []ExtractedOutput{{Index: 0, ScriptPubKeyHex: "51", ScriptType: "nonstandard"}},
			},
			{
				TXID: strings.Repeat("02", 32),
				Inputs: []ExtractedInput{{
					Index:        0,
					PreviousTXID: &previousTXID,
					PreviousVout: &previousVout,
					Prevout:      &ExtractedScript{Hex: "52", Type: "nonstandard"},
				}},
				Outputs: []ExtractedOutput{{Index: 0, ScriptPubKeyHex: "53"}},
			},
		},
	}
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCachedBlockRoundTrip(t *testing.T) {
	dir := t.TempDir()
	want := cacheFixtureBlock(5, cacheHashA)
	path, err := writeCachedBlock(dir, want)
	if err != nil {
		t.Fatal(err)
	}
	if path != cachePath(dir, 5) {
		t.Fatalf("path = %s, want %s", path, cachePath(dir, 5))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Errorf("mode = %o, want 644", info.Mode().Perm())
	}
	// Only the final file remains; no temp leftovers.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "block-5.json.gz" {
		t.Fatalf("directory entries = %v, want only block-5.json.gz", entries)
	}

	got, found, err := readCachedBlock(path, 5)
	if err != nil || !found {
		t.Fatalf("readCachedBlock = found %v, err %v", found, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, want)
	}
	if got.Size != 1234 {
		t.Errorf("Size = %d after round trip, want 1234", got.Size)
	}
	coinbase := got.Transactions[0].Inputs[0]
	if coinbase.PreviousTXID != nil || coinbase.PreviousVout != nil || coinbase.Prevout != nil {
		t.Errorf("coinbase input nil fields became non-nil: %+v", coinbase)
	}
	normal := got.Transactions[1].Inputs[0]
	if normal.PreviousVout == nil || *normal.PreviousVout != 0 || normal.Prevout == nil {
		t.Errorf("normal input lost outpoint or prevout: %+v", normal)
	}
}

func TestReadCachedBlockMissing(t *testing.T) {
	_, found, err := readCachedBlock(cachePath(t.TempDir(), 5), 5)
	if err != nil || found {
		t.Fatalf("missing file: found %v, err %v; want false, nil", found, err)
	}
}

func TestReadCachedBlockCorrupt(t *testing.T) {
	validJSON, err := json.Marshal(cacheFixtureBlock(5, cacheHashA))
	if err != nil {
		t.Fatal(err)
	}
	validGzip := gzipBytes(t, validJSON)
	jsonOf := func(block ExtractedBlock) []byte {
		data, err := json.Marshal(block)
		if err != nil {
			t.Fatal(err)
		}
		return gzipBytes(t, data)
	}
	emptyHash := cacheFixtureBlock(5, "")
	noTransactions := cacheFixtureBlock(5, cacheHashA)
	noTransactions.Transactions = nil

	tests := []struct {
		name    string
		content []byte
		reason  string
	}{
		{"not gzip", []byte("plain text"), "invalid gzip"},
		// Dropping the 8-byte trailer removes the checksum and size.
		{"truncated gzip", validGzip[:len(validGzip)-8], "invalid gzip"},
		{"invalid JSON", gzipBytes(t, []byte("{not json")), "invalid JSON"},
		{"data after JSON", gzipBytes(t, append(validJSON, []byte(" extra")...)), "invalid JSON"},
		{"wrong height", jsonOf(cacheFixtureBlock(6, cacheHashA)), "contains height 6, expected 5"},
		{"empty hash", jsonOf(emptyHash), "empty block hash"},
		{"no transactions", jsonOf(noTransactions), "no transactions"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := cachePath(t.TempDir(), 5)
			if err := os.WriteFile(path, tt.content, 0644); err != nil {
				t.Fatal(err)
			}
			_, found, err := readCachedBlock(path, 5)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if found {
				t.Error("found = true for corrupt file")
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tt.reason) {
				t.Errorf("error %q should name %s and contain %q", err, path, tt.reason)
			}
		})
	}
}

// fakeFetch stands in for Bitcoin Core and counts how often it is called.
func fakeFetch(height int, calls *int) func(string) (ExtractedBlock, error) {
	return func(hash string) (ExtractedBlock, error) {
		*calls++
		return cacheFixtureBlock(height, hash), nil
	}
}

func TestLoadBlockMissingFetchesAndWrites(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	loaded, err := loadBlock(dir, 5, cacheHashA, false, fakeFetch(5, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || loaded.FromCache || loaded.StaleHash {
		t.Fatalf("calls %d, loaded %+v; want one fetch, not from cache", calls, loaded)
	}
	if _, found, err := readCachedBlock(cachePath(dir, 5), 5); err != nil || !found {
		t.Fatalf("cache file not written: found %v, err %v", found, err)
	}
}

func TestLoadBlockCacheHit(t *testing.T) {
	dir := t.TempDir()
	if _, err := writeCachedBlock(dir, cacheFixtureBlock(5, cacheHashA)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	loaded, err := loadBlock(dir, 5, cacheHashA, false, fakeFetch(5, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || !loaded.FromCache || loaded.Block.Hash != cacheHashA {
		t.Fatalf("calls %d, loaded %+v; want cache hit without fetch", calls, loaded)
	}
}

func TestLoadBlockStaleHashRefetches(t *testing.T) {
	dir := t.TempDir()
	if _, err := writeCachedBlock(dir, cacheFixtureBlock(5, cacheHashA)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	// Core now reports hash B at height 5, e.g. after a reorg.
	loaded, err := loadBlock(dir, 5, cacheHashB, false, fakeFetch(5, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || loaded.FromCache || !loaded.StaleHash || loaded.Block.Hash != cacheHashB {
		t.Fatalf("calls %d, loaded %+v; want one refetch of hash B", calls, loaded)
	}
	rewritten, _, err := readCachedBlock(cachePath(dir, 5), 5)
	if err != nil {
		t.Fatal(err)
	}
	if rewritten.Hash != cacheHashB {
		t.Fatalf("cache file hash = %s, want %s", rewritten.Hash, cacheHashB)
	}
}

func TestLoadBlockRefreshIgnoresCache(t *testing.T) {
	dir := t.TempDir()
	if _, err := writeCachedBlock(dir, cacheFixtureBlock(5, cacheHashA)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	loaded, err := loadBlock(dir, 5, cacheHashA, true, fakeFetch(5, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || loaded.FromCache || loaded.StaleHash {
		t.Fatalf("calls %d, loaded %+v; want refetch under -refresh", calls, loaded)
	}
}

func TestLoadBlockCorruptFileIsNotRefetched(t *testing.T) {
	dir := t.TempDir()
	path := cachePath(dir, 5)
	if err := os.WriteFile(path, []byte("garbage"), 0644); err != nil {
		t.Fatal(err)
	}
	calls := 0
	_, err := loadBlock(dir, 5, cacheHashA, false, fakeFetch(5, &calls))
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("err = %v; want error naming %s", err, path)
	}
	if calls != 0 {
		t.Fatalf("fetch called %d times; corrupt files must not be silently refetched", calls)
	}
}

func TestExtractBlockCopiesSize(t *testing.T) {
	coinbase := "04ffff001d"
	block := Block{Hash: cacheHashA, Height: 5, Size: 1234, Transactions: []Transaction{{
		TXID:    strings.Repeat("01", 32),
		Inputs:  []Input{{Coinbase: &coinbase}},
		Outputs: []Output{{Index: 0}},
	}}}
	if got := extractBlock(block).Size; got != 1234 {
		t.Fatalf("extractBlock Size = %d, want 1234", got)
	}
}

// writeOldFormatCache writes a cache file as produced before the size field existed.
func writeOldFormatCache(t *testing.T, dir string, block ExtractedBlock) string {
	t.Helper()
	data, err := json.Marshal(block)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "size")
	if data, err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}
	path := cachePath(dir, block.Height)
	if err := os.WriteFile(path, gzipBytes(t, data), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadOldCacheWithoutSize(t *testing.T) {
	want := cacheFixtureBlock(5, cacheHashA)
	want.Size = 0
	path := writeOldFormatCache(t, t.TempDir(), want)
	got, found, err := readCachedBlock(path, 5)
	if err != nil || !found {
		t.Fatalf("readCachedBlock = found %v, err %v", found, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("old-format read mismatch:\n got %+v\nwant %+v", got, want)
	}
}

func TestLoadBlockReusesOldCacheWithoutSize(t *testing.T) {
	dir := t.TempDir()
	old := cacheFixtureBlock(5, cacheHashA)
	old.Size = 0
	writeOldFormatCache(t, dir, old)
	calls := 0
	loaded, err := loadBlock(dir, 5, cacheHashA, false, fakeFetch(5, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || !loaded.FromCache || loaded.Block.Size != 0 {
		t.Fatalf("calls %d, loaded %+v; want cache hit with unknown size and no refetch", calls, loaded)
	}
}

func TestLoadBlockRejectsFetchedBlockWithoutSize(t *testing.T) {
	dir := t.TempDir()
	fetch := func(hash string) (ExtractedBlock, error) {
		block := cacheFixtureBlock(5, hash)
		block.Size = 0
		return block, nil
	}
	_, err := loadBlock(dir, 5, cacheHashA, false, fetch)
	if err == nil || !strings.Contains(err.Error(), "block 5") {
		t.Fatalf("err = %v; want error naming block 5", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("cache directory entries = %v; nothing may be written without a size", entries)
	}
}

// streamFixtureBlocks: five consecutive blocks whose scripts repeat within and
// across blocks (and include an OP_RETURN output), so group unions matter.
func streamFixtureBlocks() []ExtractedBlock {
	p2wpkh := "0014" + strings.Repeat("11", 20)
	outputsPerBlock := [][]string{
		{"51", "52", p2wpkh},
		{"52", "53"},
		{p2wpkh, "54", "6a01ff"},
		{"55", "51"},
		{"56"},
	}
	var blocks []ExtractedBlock
	for i, scripts := range outputsPerBlock {
		previousTXID := strings.Repeat("cd", 32)
		previousVout := i
		var outputs []ExtractedOutput
		for j, script := range scripts {
			outputs = append(outputs, ExtractedOutput{Index: j, ScriptPubKeyHex: script})
		}
		blocks = append(blocks, ExtractedBlock{
			Height: 170 + i,
			Hash:   strings.Repeat(hex.EncodeToString([]byte{byte(i + 1)}), 32),
			Size:   1000 + i,
			Transactions: []ExtractedTransaction{
				{TXID: strings.Repeat("01", 32), Inputs: []ExtractedInput{{Index: 0, Coinbase: true}}, Outputs: outputs},
				{
					TXID: strings.Repeat("02", 32),
					Inputs: []ExtractedInput{{Index: 0, PreviousTXID: &previousTXID, PreviousVout: &previousVout,
						Prevout: &ExtractedScript{Hex: scripts[0]}}},
					Outputs: []ExtractedOutput{{Index: 0, ScriptPubKeyHex: "57"}},
				},
			},
		})
	}
	return blocks
}

func TestCompactBlockOf(t *testing.T) {
	block := streamFixtureBlocks()[2]
	got, err := compactBlockOf(block)
	if err != nil {
		t.Fatal(err)
	}
	want, err := collectBlockBasicElements(block)
	if err != nil {
		t.Fatal(err)
	}
	if got.Height != 172 || got.Hash != block.Hash || got.Size != 1002 || got.TxCount != 2 {
		t.Fatalf("compact identity = %d/%s size %d txs %d", got.Height, got.Hash, got.Size, got.TxCount)
	}
	if !reflect.DeepEqual(got.Elements, want) {
		t.Fatalf("compact elements = %+v, want %+v", got.Elements, want)
	}
}

func TestStreamingGroupsMatchBatch(t *testing.T) {
	blocks := streamFixtureBlocks()
	end := blocks[len(blocks)-1].Height
	for _, tt := range []struct {
		name      string
		n         int
		lastCount int
	}{{"N=1", 1, 1}, {"N=2", 2, 1}, {"N=3", 3, 2}} {
		t.Run(tt.name, func(t *testing.T) {
			batch := groupBlocks(blocks, tt.n)
			acc := groupAccumulator{size: tt.n, end: end}
			var streamed []compactGroup
			for _, block := range blocks {
				compact, err := compactBlockOf(block)
				if err != nil {
					t.Fatal(err)
				}
				if group, ready := acc.add(compact); ready {
					streamed = append(streamed, group)
				}
			}
			if len(acc.blocks) != 0 {
				t.Fatalf("%d blocks left unreleased", len(acc.blocks))
			}
			if len(streamed) != len(batch) {
				t.Fatalf("%d streamed groups, want %d", len(streamed), len(batch))
			}
			if got := len(streamed[len(streamed)-1].Blocks); got != tt.lastCount {
				t.Fatalf("final group has %d blocks, want %d", got, tt.lastCount)
			}
			for i, old := range batch {
				got := streamed[i]
				if got.StartHeight != old.StartHeight || got.EndHeight != old.EndHeight || len(got.Blocks) != len(old.Blocks) {
					t.Fatalf("group %d = %d-%d (%d blocks), want %d-%d (%d)", i, got.StartHeight, got.EndHeight, len(got.Blocks), old.StartHeight, old.EndHeight, len(old.Blocks))
				}
				for j := range old.Blocks {
					if got.Blocks[j].Height != old.Blocks[j].Height || got.Blocks[j].Hash != old.Blocks[j].Hash {
						t.Fatalf("group %d member %d differs", i, j)
					}
				}
				wantElements, err := collectGroupBasicElements(old)
				if err != nil {
					t.Fatal(err)
				}
				gotElements := compactGroupElements(got)
				if !reflect.DeepEqual(gotElements, wantElements) {
					t.Fatalf("group %d elements = %+v, want %+v", i, gotElements, wantElements)
				}
				var wantFilter, gotFilter []byte
				var wantKey, gotKey [gcs.KeySize]byte
				var err1, err2, err3, err4 error
				if tt.n == 1 {
					wantFilter, err1 = buildBasicFilter(old.Blocks[0])
					gotFilter, err2 = buildBasicFilterFromElements(got.Blocks[0].Hash, gotElements.Elements)
					wantKey, err3 = basicFilterKey(old.Blocks[0].Hash)
					gotKey, err4 = basicFilterKey(got.Blocks[0].Hash)
				} else {
					wantFilter, err1 = buildGroupedFilter(old, tt.n, wantElements.Elements, bip158P, bip158M)
					gotFilter, err2 = buildGroupedFilterFor(got.StartHeight, got.EndHeight, got.ids(), tt.n, gotElements.Elements, bip158P, bip158M)
					wantKey, err3 = experimentalGroupKey(old, tt.n)
					gotKey, err4 = experimentalGroupKeyFor(got.StartHeight, got.EndHeight, got.ids(), tt.n)
				}
				for _, err := range []error{err1, err2, err3, err4} {
					if err != nil {
						t.Fatal(err)
					}
				}
				if !bytes.Equal(gotFilter, wantFilter) {
					t.Fatalf("group %d filter = %x, want %x", i, gotFilter, wantFilter)
				}
				if gotKey != wantKey {
					t.Fatalf("group %d key = %x, want %x", i, gotKey, wantKey)
				}
			}
		})
	}
}

func TestGroupAccumulatorBoundsMatchBatchGroups(t *testing.T) {
	acc := groupAccumulator{size: 3, end: 174}
	if start, last := acc.bounds(170); start != 170 || last != 172 {
		t.Fatalf("bounds(170) = %d-%d, want 170-172", start, last)
	}
	acc.add(compactBlock{Height: 170})
	if start, last := acc.bounds(171); start != 170 || last != 172 {
		t.Fatalf("bounds(171) = %d-%d, want 170-172", start, last)
	}
	acc = groupAccumulator{size: 3, end: 174}
	if start, last := acc.bounds(173); start != 173 || last != 174 {
		t.Fatalf("bounds(173) = %d-%d, want 173-174 (partial final group)", start, last)
	}
}

func TestLoadCachedOnly(t *testing.T) {
	dir := t.TempDir()
	want := cacheFixtureBlock(5, cacheHashA)
	if _, err := writeCachedBlock(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := loadCachedOnly(dir, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("offline load mismatch:\n got %+v\nwant %+v", got, want)
	}
	if _, err := loadCachedOnly(dir, 6); err == nil || !strings.Contains(err.Error(), "block 6") {
		t.Fatalf("missing height: err = %v; want error naming block 6", err)
	}
}

// streamFixtureGroups groups the first count fixture blocks the same way main does.
func streamFixtureGroups(t *testing.T, count, n int) []compactGroup {
	t.Helper()
	blocks := streamFixtureBlocks()[:count]
	acc := groupAccumulator{size: n, end: blocks[len(blocks)-1].Height}
	var groups []compactGroup
	for _, block := range blocks {
		compact, err := compactBlockOf(block)
		if err != nil {
			t.Fatal(err)
		}
		if group, ready := acc.add(compact); ready {
			groups = append(groups, group)
		}
	}
	return groups
}

func TestFilterParams(t *testing.T) {
	p, m, err := filterParams(1, bip158P, bip158M, false)
	if err != nil || p != bip158P || m != bip158M {
		t.Fatalf("N=1 defaults = %d/%d, %v; want BIP158 values", p, m, err)
	}
	if _, _, err := filterParams(1, 21, 3139724, true); err == nil {
		t.Fatal("N=1 with -group-p/-group-m accepted")
	}
	if p, m, err := filterParams(2, 21, 3139724, true); err != nil || p != 21 || m != 3139724 {
		t.Fatalf("N=2 P=21 = %d/%d, %v", p, m, err)
	}
	for _, bad := range []struct {
		p int
		m uint64
	}{{0, bip158M}, {33, bip158M}, {bip158P, 0}} {
		if _, _, err := filterParams(2, bad.p, bad.m, true); err == nil {
			t.Errorf("accepted P=%d M=%d", bad.p, bad.m)
		}
	}
}

func TestBasicFilterIgnoresGroupParams(t *testing.T) {
	block := streamFixtureBlocks()[0]
	group := streamFixtureGroups(t, 1, 1)[0]
	p, m, err := filterParams(1, bip158P, bip158M, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := buildGroupFilter(group, 1, compactGroupElements(group).Elements, p, m)
	if err != nil {
		t.Fatal(err)
	}
	want, err := buildBasicFilter(block)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("N=1 filter = %x, want BIP158 %x", got, want)
	}
}

func TestGroupFilterWithOtherParams(t *testing.T) {
	group := streamFixtureGroups(t, 2, 2)[0]
	elements := compactGroupElements(group).Elements
	const m21 = 3139724 // nearest integer to 1.497137 * 2^21
	filter21, err := buildGroupFilter(group, 2, elements, 21, m21)
	if err != nil {
		t.Fatal(err)
	}
	filter19, err := buildGroupFilter(group, 2, elements, bip158P, bip158M)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(filter21, filter19) {
		t.Fatal("P=21 filter equals P=19 filter")
	}
	key, err := experimentalGroupKeyFor(group.StartHeight, group.EndHeight, group.ids(), 2)
	if err != nil {
		t.Fatal(err)
	}
	results, err := matchQueries(filter21, key, [][]byte{elements[0]}, 21, m21)
	if err != nil || !results[0] {
		t.Fatalf("group element not found with P=21: %v, %v", results, err)
	}
}

func TestGroupCSV(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.csv")
	table, err := createGroupCSV(path)
	if err != nil {
		t.Fatal(err)
	}
	groups := streamFixtureGroups(t, 3, 2)
	var filterBytes []int
	for i, group := range groups {
		elements := compactGroupElements(group)
		filter, err := buildGroupFilter(group, 2, elements.Elements, bip158P, bip158M)
		if err != nil {
			t.Fatal(err)
		}
		filterBytes = append(filterBytes, len(filter))
		row, unsized := csvRow(2, bip158P, bip158M, i, group, elements, len(filter))
		if unsized != 0 {
			t.Fatalf("group %d: %d unsized blocks", i, unsized)
		}
		if err := table.write(row); err != nil {
			t.Fatal(err)
		}
	}
	if err := table.close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(file).ReadAll()
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	itoa := func(v int) string { return strconv.Itoa(v) }
	want := [][]string{
		csvHeader,
		// Blocks 170-171: scripts {51,52,p2wpkh,57} and {52,53,57}.
		{"2", "19", "784931", "0", "170", "171", "2", "4", "2", "7", "5", itoa(filterBytes[0]), "2001"},
		// Block 172: the OP_RETURN output is excluded.
		{"2", "19", "784931", "1", "172", "172", "1", "2", "1", "3", "3", itoa(filterBytes[1]), "1002"},
	}
	if !reflect.DeepEqual(records, want) {
		t.Fatalf("CSV = %v\nwant %v", records, want)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createGroupCSV(path); err == nil {
		t.Fatal("createGroupCSV overwrote an existing file")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("existing CSV changed: %v", err)
	}
	// A block without a recorded size is counted and contributes 0 bytes.
	unsizedGroup := groups[1]
	unsizedGroup.Blocks = []compactBlock{unsizedGroup.Blocks[0]}
	unsizedGroup.Blocks[0].Size = 0
	row, unsized := csvRow(2, bip158P, bip158M, 1, unsizedGroup, compactGroupElements(unsizedGroup), 0)
	if unsized != 1 || row[len(row)-1] != "0" {
		t.Fatalf("unsized block: count %d, block_bytes %s", unsized, row[len(row)-1])
	}
}

func mustQuerySet(t *testing.T, name string, hexes ...string) querySet {
	t.Helper()
	set := querySet{Name: name}
	for _, value := range hexes {
		element, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		set.Elements = append(set.Elements, element)
	}
	return set
}

// evaluateFixture runs the same per-group steps as main with one filter
// configuration and one repetition, and returns the per-set stats.
func evaluateFixture(t *testing.T, blocks []ExtractedBlock, n int, sets []querySet) []setStats {
	t.Helper()
	p, m, err := filterParams(n, bip158P, bip158M, false)
	if err != nil {
		t.Fatal(err)
	}
	stats, _, _ := runFixtureExperiment(t, blocks, n, []filterConfig{{P: p, M: m}}, sets, 0, 1)
	return stats[0]
}

// runFixtureExperiment runs main's per-group experiment steps over fixture
// blocks and returns the stats, every group's filters and the experiment.
func runFixtureExperiment(t *testing.T, blocks []ExtractedBlock, n int, configs []filterConfig, sets []querySet,
	warmup, repeats int) ([][]setStats, [][][]byte, *experiment) {
	t.Helper()
	exp, err := newExperiment(n, configs, sets, warmup, repeats)
	if err != nil {
		t.Fatal(err)
	}
	acc := groupAccumulator{size: n, end: blocks[len(blocks)-1].Height}
	var filters [][][]byte
	for _, block := range blocks {
		compact, err := compactBlockOf(block)
		if err != nil {
			t.Fatal(err)
		}
		group, ready := acc.add(compact)
		if !ready {
			continue
		}
		result, err := exp.evaluateGroup(group)
		if err != nil {
			t.Fatal(err)
		}
		filters = append(filters, result.Filters)
	}
	exp.finish()
	return exp.stats, filters, exp
}

func TestParseQuerySets(t *testing.T) {
	sets, err := parseQuerySets([]byte(`[{"name":"a","elements":["51","52","51","AB"]},{"name":"b","elements":["53"]}]`))
	if err != nil {
		t.Fatal(err)
	}
	want := []querySet{{Name: "a", Elements: [][]byte{{0x51}, {0x52}, {0xab}}}, {Name: "b", Elements: [][]byte{{0x53}}}}
	if !reflect.DeepEqual(sets, want) {
		t.Fatalf("sets = %+v, want %+v", sets, want)
	}
	for name, input := range map[string]string{
		"bad hex":          `[{"name":"a","elements":["zz"]}]`,
		"empty element":    `[{"name":"a","elements":[""]}]`,
		"empty set":        `[{"name":"a","elements":[]}]`,
		"missing elements": `[{"name":"a"}]`,
		"duplicate name":   `[{"name":"a","elements":["51"]},{"name":"a","elements":["52"]}]`,
		"empty name":       `[{"name":"","elements":["51"]}]`,
		"no sets":          `[]`,
		"unknown field":    `[{"name":"a","elements":["51"],"extra":1}]`,
		"trailing data":    `[{"name":"a","elements":["51"]}] x`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseQuerySets([]byte(input)); err == nil {
				t.Fatalf("accepted %s", input)
			}
		})
	}
}

func TestQuerySetsTwoLevel(t *testing.T) {
	blocks := streamFixtureBlocks()[:4] // heights 170-173; N=2 gives groups 170-171 and 172-173
	sets := []querySet{
		mustQuerySet(t, "in-172", "54"), // script "54" occurs only in block 172
		mustQuerySet(t, "absent", "0014"+strings.Repeat("ab", 20), "0014"+strings.Repeat("cd", 20)),
	}
	stats := evaluateFixture(t, blocks, 2, sets)
	var baseline int64
	for _, block := range blocks {
		filter, err := buildBasicFilter(block)
		if err != nil {
			t.Fatal(err)
		}
		baseline += int64(len(filter))
	}
	in := stats[0]
	if in.B != 4 || in.G != 2 || in.QG != 2 || in.GPlus != 1 || in.RelevantGroups != 1 || in.FPG != 0 || in.QB != 2 {
		t.Fatalf("in-172 group stats = %+v", in)
	}
	if in.RelevantBlocks != 1 || in.CandidateBlocks != 1 || in.FPB != 0 || in.CBlocksTrue != 1002 || in.CBlocksFalse != 0 {
		t.Fatalf("in-172 block stats = %+v", in)
	}
	if in.CFilterBaseline != baseline {
		t.Fatalf("C_filter_baseline = %d, want %d", in.CFilterBaseline, baseline)
	}
	absent := stats[1]
	if absent.RelevantBlocks != 0 || absent.CBlocksTrue != 0 || absent.RelevantGroups != 0 {
		t.Fatalf("absent stats = %+v", absent)
	}
}

func TestSetStatsClassification(t *testing.T) {
	s := setStats{Name: "x"}
	steps := []struct {
		positive bool
		filter   int
		blocks   []blockOutcome
	}{
		// Positive group without relevant blocks: one group FP and one block FP.
		{true, 100, []blockOutcome{{Height: 10, Size: 1000, FilterBytes: 10, Candidate: true}, {Height: 11, Size: 2000, FilterBytes: 20}}},
		// Positive group with one relevant candidate and one false candidate.
		{true, 200, []blockOutcome{{Height: 12, Size: 3000, FilterBytes: 30, Candidate: true, Relevant: true}, {Height: 13, Size: 4000, FilterBytes: 40, Candidate: true}}},
		// Negative group: level 2 does not run, so its candidate flag is ignored.
		{false, 300, []blockOutcome{{Height: 14, Size: 5000, FilterBytes: 50, Candidate: true}}},
	}
	for _, step := range steps {
		if err := s.addGroup(true, step.filter, step.positive, step.blocks); err != nil {
			t.Fatal(err)
		}
	}
	want := setStats{Name: "x", B: 5, G: 3, GPlus: 2, QG: 3, QB: 4, CGroup: 600, CLevel2: 100, CFilterBaseline: 150,
		RelevantGroups: 1, FPG: 1, RelevantBlocks: 1, CandidateBlocks: 3, FPB: 2, CBlocksTrue: 3000, CBlocksFalse: 5000}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("stats = %+v\nwant %+v", s, want)
	}
	row := s.row(2, bip158P, bip158M, 10, 14)
	if row[10] != strconv.FormatFloat(2.0/3.0, 'g', -1, 64) || row[15] != "700" || row[24] != "8700" {
		t.Fatalf("row r_G %s C_filter %s C_comm %s", row[10], row[15], row[24])
	}
}

func TestSetStatsDetectsMissedRelevantBlocks(t *testing.T) {
	cases := map[string]struct {
		grouped, positive bool
		block             blockOutcome
		want              string
	}{
		"positive group, relevant not candidate": {true, true, blockOutcome{Height: 12, Size: 1, Relevant: true}, "block 12"},
		"negative group with relevant block":     {true, false, blockOutcome{Height: 12, Size: 1, Relevant: true, Candidate: true}, "group 12-12"},
		"N=1, relevant not candidate":            {false, false, blockOutcome{Height: 12, Size: 1, Relevant: true}, "block 12"},
		"candidate without size":                 {false, false, blockOutcome{Height: 12, Candidate: true}, "block 12"},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			s := setStats{Name: "wallet"}
			err := s.addGroup(tt.grouped, 10, tt.positive, []blockOutcome{tt.block})
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), `"wallet"`) {
				t.Fatalf("err = %v; want error naming %s and the set", err, tt.want)
			}
		})
	}
}

func TestQuerySetsBaselineN1(t *testing.T) {
	blocks := streamFixtureBlocks()[:4]
	stats := evaluateFixture(t, blocks, 1, []querySet{mustQuerySet(t, "in-172", "54")})
	s := stats[0]
	if s.G != 0 || s.GPlus != 0 || s.QG != 0 || s.CGroup != 0 || s.FPG != 0 || s.RelevantGroups != 0 {
		t.Fatalf("N=1 group fields = %+v", s)
	}
	if s.QB != s.B || s.B != 4 || s.CLevel2 != s.CFilterBaseline {
		t.Fatalf("N=1: Q_B %d B %d C_level2 %d baseline %d", s.QB, s.B, s.CLevel2, s.CFilterBaseline)
	}
	if row := s.row(1, bip158P, bip158M, 170, 173); row[10] != "" {
		t.Fatalf("N=1 r_G = %q, want empty", row[10])
	}
}

func TestQuerySetsGroundTruthIndependentOfN(t *testing.T) {
	blocks := streamFixtureBlocks()
	sets := []querySet{mustQuerySet(t, "mixed", "54", "56", "0014"+strings.Repeat("ab", 20))}
	base := evaluateFixture(t, blocks, 1, sets)[0]
	if base.RelevantBlocks != 2 || base.CBlocksTrue != 1002+1004 {
		t.Fatalf("N=1 relevant %d bytes %d", base.RelevantBlocks, base.CBlocksTrue)
	}
	for _, n := range []int{2, 3} {
		got := evaluateFixture(t, blocks, n, sets)[0]
		if got.RelevantBlocks != base.RelevantBlocks || got.CBlocksTrue != base.CBlocksTrue || got.CFilterBaseline != base.CFilterBaseline {
			t.Fatalf("N=%d: relevant %d bytes %d baseline %d; N=1 gave %d, %d, %d", n,
				got.RelevantBlocks, got.CBlocksTrue, got.CFilterBaseline, base.RelevantBlocks, base.CBlocksTrue, base.CFilterBaseline)
		}
	}
}

func TestResultsCSV(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.csv")
	table, err := createCSV(path, resultsHeader)
	if err != nil {
		t.Fatal(err)
	}
	s := setStats{Name: "w", W: 1}
	row := resultsRow(&s, 1, bip158P, bip158M, 170, 171, runTiming{Repeats: 1})
	if len(row) != len(resultsHeader) {
		t.Fatalf("row has %d fields, header %d", len(row), len(resultsHeader))
	}
	if err := table.write(row); err != nil {
		t.Fatal(err)
	}
	if err := table.close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(file).ReadAll()
	file.Close()
	if err != nil || len(records) != 2 || !reflect.DeepEqual(records[0], resultsHeader) {
		t.Fatalf("records = %v, %v", records, err)
	}
	if _, err := createCSV(path, resultsHeader); err == nil {
		t.Fatal("createCSV overwrote an existing file")
	}
}

func TestFilterMatchAnyBothPaths(t *testing.T) {
	group := streamFixtureGroups(t, 1, 1)[0]
	elements := compactGroupElements(group).Elements
	absent := [][]byte{{0x01, 0x02}, {0x03, 0x04}, {0x05, 0x06}}
	key, err := basicFilterKey(group.Blocks[0].Hash)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []uint64{bip158M, 1 << 33} { // the second makes N*M exceed 32 bits
		filter, err := gcs.BuildGCSFilter(19, m, key, elements)
		if err != nil {
			t.Fatal(err)
		}
		member := append([][]byte{elements[0]}, absent...) // w >= N/2 selects the hash path
		if ok, err := filterMatchAny(filter, m, key, member); err != nil || !ok {
			t.Fatalf("M=%d: member set not matched: %v", m, err)
		}
		if ok, err := filterMatchAny(filter, m, key, absent); err != nil || ok {
			t.Fatalf("M=%d: absent set matched: %v", m, err)
		}
	}
}

func TestParseGroupParams(t *testing.T) {
	configs, err := parseGroupParams("19:784931, 21:3139724")
	if err != nil || !reflect.DeepEqual(configs, []filterConfig{{19, 784931}, {21, 3139724}}) {
		t.Fatalf("configs = %v, %v", configs, err)
	}
	for _, bad := range []string{"", "19", "19:", ":5", "a:1", "19:x", "0:5", "33:5", "19:0", "19:784931,19:784931", "19:784931,"} {
		if _, err := parseGroupParams(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := resolveFilterConfigs(2, 21, 3139724, true, "19:784931"); err == nil {
		t.Error("-group-params with -group-p accepted")
	}
	if _, err := resolveFilterConfigs(1, bip158P, bip158M, false, "19:784931"); err == nil {
		t.Error("-group-params with N=1 accepted")
	}
	if got, err := resolveFilterConfigs(2, bip158P, bip158M, false, ""); err != nil || !reflect.DeepEqual(got, []filterConfig{{bip158P, bip158M}}) {
		t.Errorf("default configs = %v, %v", got, err)
	}
}

func zeroTimes(stats [][]setStats) [][]setStats {
	out := make([][]setStats, len(stats))
	for c := range stats {
		out[c] = append([]setStats(nil), stats[c]...)
		for s := range out[c] {
			out[c][s].QueryLevel1, out[c][s].QueryLevel2 = 0, 0
		}
	}
	return out
}

var (
	configA = filterConfig{P: 19, M: 784931}
	configB = filterConfig{P: 21, M: 3139724}
)

func experimentFixtureSets(t *testing.T) []querySet {
	return []querySet{
		mustQuerySet(t, "in-172", "54"),
		mustQuerySet(t, "mixed", "54", "56", "0014"+strings.Repeat("ab", 20)),
		mustQuerySet(t, "absent", "0014"+strings.Repeat("ab", 20), "0014"+strings.Repeat("cd", 20)),
	}
}

func TestExperimentTwoConfigsMatchSingleRuns(t *testing.T) {
	blocks := streamFixtureBlocks()
	sets := experimentFixtureSets(t)
	both, bothFilters, _ := runFixtureExperiment(t, blocks, 2, []filterConfig{configA, configB}, sets, 0, 1)
	for c, config := range []filterConfig{configA, configB} {
		single, singleFilters, _ := runFixtureExperiment(t, blocks, 2, []filterConfig{config}, sets, 0, 1)
		if !reflect.DeepEqual(zeroTimes(both)[c], zeroTimes(single)[0]) {
			t.Fatalf("config %v: stats differ from a single-config pass", config)
		}
		for g := range singleFilters {
			if !bytes.Equal(bothFilters[g][c], singleFilters[g][0]) {
				t.Fatalf("config %v group %d: filter bytes differ", config, g)
			}
		}
	}
	if bytes.Equal(bothFilters[0][0], bothFilters[0][1]) {
		t.Fatal("P=19 and P=21 group filters are identical")
	}
}

func TestExperimentLevel2QueriedOncePerBlock(t *testing.T) {
	blocks := streamFixtureBlocks()[:4] // N=2: groups 170-171 and 172-173
	sets := []querySet{mustQuerySet(t, "in-172", "54")}
	stats, _, exp := runFixtureExperiment(t, blocks, 2, []filterConfig{configA, configB}, sets, 0, 1)
	// Group 172-173 is positive under both configurations; each of its
	// blocks is queried once, not once per configuration.
	if stats[0][0].GPlus != 1 || stats[1][0].GPlus != 1 || stats[0][0].QB != 2 || stats[1][0].QB != 2 {
		t.Fatalf("stats = %+v / %+v", stats[0][0], stats[1][0])
	}
	if exp.level2Calls != 2 {
		t.Fatalf("level-2 calls = %d, want 2", exp.level2Calls)
	}
}

func TestExperimentRepeatsKeepMeasurements(t *testing.T) {
	blocks := streamFixtureBlocks()
	sets := experimentFixtureSets(t)
	for _, n := range []int{1, 2} {
		configs := []filterConfig{configA}
		if n > 1 {
			configs = []filterConfig{configA, configB}
		}
		base, baseFilters, _ := runFixtureExperiment(t, blocks, n, configs, sets, 0, 1)
		repeated, repeatedFilters, exp := runFixtureExperiment(t, blocks, n, configs, sets, 1, 3)
		if !reflect.DeepEqual(zeroTimes(base), zeroTimes(repeated)) || !reflect.DeepEqual(baseFilters, repeatedFilters) {
			t.Fatalf("N=%d: repetitions changed the measurements", n)
		}
		if len(exp.groupBuild) != 4 || len(exp.level2) != 4 {
			t.Fatalf("N=%d: %d repetitions recorded, want 4", n, len(exp.groupBuild))
		}
	}
}

func TestMedianDuration(t *testing.T) {
	for _, tt := range []struct {
		values []time.Duration
		want   time.Duration
	}{{nil, 0}, {[]time.Duration{7}, 7}, {[]time.Duration{50, 10, 30}, 30}, {[]time.Duration{40, 10, 30, 20}, 25}} {
		if got := medianDuration(tt.values); got != tt.want {
			t.Errorf("median(%v) = %d, want %d", tt.values, got, tt.want)
		}
	}
}

func TestRunManifest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.json")
	manifest := runManifest{Commit: "abc", GoVersion: "go1.27.1", BtcutilVersion: "v1.1.6", CoreVersion: "v31.1.0",
		Hardware: readHardwareFacts(), Args: []string{"-offline"}, StartHeight: 1, EndHeight: 2, GroupSize: 16,
		FilterParams: []filterConfig{configA, configB}, TimingWarmup: 1, TimingRepeats: 5,
		QuerySets: "profiles.json", QuerySetsSHA256: sha256Hex([]byte("x")), StartedAt: "s", FinishedAt: "f"}
	if err := writeRunManifest(path, manifest); err != nil {
		t.Fatal(err)
	}
	if err := writeRunManifest(path, manifest); err == nil {
		t.Fatal("writeRunManifest overwrote an existing file")
	}
	if err := ensureAbsent(path); err == nil {
		t.Fatal("ensureAbsent accepted an existing file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"commit", "vcs_modified", "allow_dirty", "go_version", "btcutil_version",
		"bitcoin_core_version", "hardware", "args", "start_height", "end_height", "group_size", "filter_params",
		"timing_warmup", "timing_repeats", "query_sets", "query_sets_sha256", "started_at", "finished_at"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("manifest lacks %s", key)
		}
	}
	hardware := fields["hardware"].(map[string]any)
	for _, key := range []string{"os", "arch", "kernel", "cpu_model", "cpu_count", "mem_total_kb"} {
		if _, ok := hardware[key]; !ok {
			t.Errorf("hardware lacks %s", key)
		}
	}
}

func TestBuildFactsDecision(t *testing.T) {
	info := func(modified string) *debug.BuildInfo {
		bi := &debug.BuildInfo{GoVersion: "go1.27.1",
			Deps: []*debug.Module{{Path: "github.com/btcsuite/btcd/btcutil", Version: "v1.1.6"}}}
		if modified != "" {
			bi.Settings = []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.modified", Value: modified}}
		}
		return bi
	}
	clean := buildFactsFrom(info("false"))
	if clean.Revision != "abc" || !clean.HasVCS || clean.Modified || clean.BtcutilVersion != "v1.1.6" || clean.GoVersion != "go1.27.1" {
		t.Fatalf("facts = %+v", clean)
	}
	if err := checkBuildFacts(clean, false); err != nil {
		t.Fatal(err)
	}
	for name, facts := range map[string]buildFacts{"modified": buildFactsFrom(info("true")), "no vcs": buildFactsFrom(info(""))} {
		if err := checkBuildFacts(facts, false); err == nil {
			t.Errorf("%s binary accepted", name)
		}
		if err := checkBuildFacts(facts, true); err != nil {
			t.Errorf("%s binary refused with -allow-dirty: %v", name, err)
		}
	}
	if facts := buildFactsFrom(nil); facts.HasVCS {
		t.Fatal("nil build info reported VCS")
	}
}
