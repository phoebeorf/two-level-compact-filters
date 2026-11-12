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
	"strconv"
	"strings"
	"testing"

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
