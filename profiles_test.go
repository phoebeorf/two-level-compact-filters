package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// profileFixtureBlocks returns n consecutive blocks from height 1000. Each
// block has two scripts of its own (an output and a prevout), the script "57"
// shared by all blocks, and one script shared with its neighbour.
func profileFixtureBlocks(n int) []ExtractedBlock {
	blocks := make([]ExtractedBlock, n)
	for i := range blocks {
		height := 1000 + i
		previousTXID := strings.Repeat("cd", 32)
		previousVout := 0
		blocks[i] = ExtractedBlock{
			Height: height,
			Hash:   fmt.Sprintf("%064x", height),
			Size:   2000 + i,
			Transactions: []ExtractedTransaction{
				{TXID: strings.Repeat("01", 32), Inputs: []ExtractedInput{{Index: 0, Coinbase: true}},
					Outputs: []ExtractedOutput{
						{Index: 0, ScriptPubKeyHex: fmt.Sprintf("a914%040x", height)},
						{Index: 1, ScriptPubKeyHex: "57"},
						{Index: 2, ScriptPubKeyHex: fmt.Sprintf("6b%04x", height/2)},
					}},
				{TXID: strings.Repeat("02", 32),
					Inputs: []ExtractedInput{{Index: 0, PreviousTXID: &previousTXID, PreviousVout: &previousVout,
						Prevout: &ExtractedScript{Hex: fmt.Sprintf("a914%040x", height+100000)}}},
					Outputs: []ExtractedOutput{{Index: 0, ScriptPubKeyHex: "57"}}},
			},
		}
	}
	return blocks
}

func fixtureReader(blocks []ExtractedBlock) func(int) (ExtractedBlock, error) {
	byHeight := make(map[int]ExtractedBlock, len(blocks))
	for _, block := range blocks {
		byHeight[block.Height] = block
	}
	return func(height int) (ExtractedBlock, error) {
		block, ok := byHeight[height]
		if !ok {
			return ExtractedBlock{}, fmt.Errorf("fixture block %d missing", height)
		}
		return block, nil
	}
}

// fixtureScriptBlocks counts, for every eligible script, the fixture blocks containing it.
func fixtureScriptBlocks(t *testing.T, blocks []ExtractedBlock) map[string]int {
	t.Helper()
	counts := make(map[string]int)
	for _, block := range blocks {
		elements, err := collectBlockBasicElements(block)
		if err != nil {
			t.Fatal(err)
		}
		for _, script := range elements.Elements {
			counts[string(script)]++
		}
	}
	return counts
}

var testProfileSpecs = []profileSpec{
	{W: 10, A: 0, Distribution: "none", SeedIndex: 0},
	{W: 10, A: 3, Distribution: "clustered", SeedIndex: 0},
	{W: 10, A: 5, Distribution: "dispersed", SeedIndex: 1},
	{W: 6, A: 6, Distribution: "dispersed", SeedIndex: 0},
}

const testProfileWindow = 5

func generateTestProfiles(t *testing.T, blocks []ExtractedBlock, specs []profileSpec, base uint64) []generatedProfile {
	t.Helper()
	profiles, _, err := generateProfiles(specs, base, blocks[0].Height, blocks[len(blocks)-1].Height,
		testProfileWindow, profileCandidatesPerBlock, fixtureReader(blocks))
	if err != nil {
		t.Fatal(err)
	}
	return profiles
}

func TestProfileSpecs(t *testing.T) {
	specs := profileSpecs()
	if len(specs) != 75 {
		t.Fatalf("%d specs, want 75", len(specs))
	}
	names := make(map[string]bool)
	perW := make(map[int]int)
	for _, spec := range specs {
		if names[spec.name()] {
			t.Fatalf("duplicate name %s", spec.name())
		}
		names[spec.name()] = true
		if spec.A > spec.W || (spec.A == 0) != (spec.Distribution == "none") {
			t.Fatalf("invalid spec %+v", spec)
		}
		perW[spec.W]++
	}
	if perW[10] != 15 || perW[100] != 25 || perW[1000] != 35 {
		t.Fatalf("sets per w = %v, want 15/25/35", perW)
	}
	if specs[0].name() != "w10-a0-none-s0" {
		t.Fatalf("first spec %s", specs[0].name())
	}
}

func TestGenerateProfilesDeterministic(t *testing.T) {
	blocks := profileFixtureBlocks(20)
	first := generateTestProfiles(t, blocks, testProfileSpecs, 7)
	second := generateTestProfiles(t, blocks, testProfileSpecs, 7)
	if !reflect.DeepEqual(first, second) {
		t.Fatal("same seed gave different profiles")
	}
	firstJSON, err := profilesJSON(first)
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := profilesJSON(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("same seed gave different JSON bytes")
	}
	if other := generateTestProfiles(t, blocks, testProfileSpecs, 8); reflect.DeepEqual(first, other) {
		t.Fatal("different base seeds gave the same profiles")
	}
	// A set does not depend on which other sets are generated with it.
	alone := generateTestProfiles(t, blocks, testProfileSpecs[2:3], 7)
	if !reflect.DeepEqual(alone[0], first[2]) {
		t.Fatal("profile changed when generated without the other sets")
	}
}

func TestGeneratedProfileProperties(t *testing.T) {
	blocks := profileFixtureBlocks(20)
	scriptBlocks := fixtureScriptBlocks(t, blocks)
	for _, profile := range generateTestProfiles(t, blocks, testProfileSpecs, 7) {
		spec := profile.Spec
		if len(profile.Elements) != spec.W || len(profile.Heights) != spec.A || spec.A > spec.W {
			t.Fatalf("%s: %d elements, %d heights", spec.name(), len(profile.Elements), len(profile.Heights))
		}
		distinct := make(map[string]bool)
		for _, element := range profile.Elements {
			distinct[string(element)] = true
		}
		heights := make(map[int]bool)
		for _, height := range profile.Heights {
			heights[height] = true
		}
		if len(distinct) != spec.W || len(heights) != spec.A {
			t.Fatalf("%s: elements or heights not distinct", spec.name())
		}
		if spec.Distribution == "clustered" {
			if profile.WindowEnd-profile.WindowStart+1 != testProfileWindow {
				t.Fatalf("%s: window %d-%d", spec.name(), profile.WindowStart, profile.WindowEnd)
			}
			for _, height := range profile.Heights {
				if height < profile.WindowStart || height > profile.WindowEnd {
					t.Fatalf("%s: height %d outside window %d-%d", spec.name(), height, profile.WindowStart, profile.WindowEnd)
				}
			}
		} else if profile.WindowStart != -1 || profile.WindowEnd != -1 {
			t.Fatalf("%s: unexpected window", spec.name())
		}
		// Chosen block scripts occur in exactly one fixture block, never a shared one.
		for _, element := range profile.Elements[:spec.A] {
			if scriptBlocks[string(element)] != 1 {
				t.Fatalf("%s: chosen %x occurs in %d blocks", spec.name(), element, scriptBlocks[string(element)])
			}
		}
		for _, random := range profile.Randoms {
			if len(random) != 22 || random[0] != 0x00 || random[1] != 0x14 || scriptBlocks[string(random)] != 0 {
				t.Fatalf("%s: bad random script %x", spec.name(), random)
			}
		}
	}
}

func TestProfileWithoutUniqueCandidateFails(t *testing.T) {
	// In streamFixtureBlocks, every script of block 170 also occurs in another block.
	blocks := streamFixtureBlocks()
	spec := profileSpec{W: 10, A: 5, Distribution: "dispersed", SeedIndex: 0} // selects all five blocks
	_, _, err := generateProfiles([]profileSpec{spec}, 7, 170, 174, testProfileWindow, profileCandidatesPerBlock, fixtureReader(blocks))
	if err == nil || !strings.Contains(err.Error(), "block 170") {
		t.Fatalf("err = %v; want error naming block 170", err)
	}
}

func TestProfileSkipsBlockWithoutUniqueScript(t *testing.T) {
	blocks := profileFixtureBlocks(20)
	spec := profileSpec{W: 10, A: 4, Distribution: "dispersed", SeedIndex: 0}
	plan, err := planProfile(spec, 7, 1000, 1019, testProfileWindow)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Draws) != spec.A+profileSpares(spec.A) {
		t.Fatalf("%d draws, want a + %d spares", len(plan.Draws), profileSpares(spec.A))
	}
	// Remove both scripts of its own from the first drawn block, so that it
	// has no unique script; the first spare must take its place.
	target := plan.Draws[0]
	block := &blocks[target-1000]
	block.Transactions[0].Outputs[0].ScriptPubKeyHex = "57"
	block.Transactions[1].Inputs[0].Prevout.Hex = "57"
	profiles, stats, err := generateProfiles([]profileSpec{spec}, 7, 1000, 1019, testProfileWindow,
		profileCandidatesPerBlock, fixtureReader(blocks))
	if err != nil {
		t.Fatal(err)
	}
	profile := profiles[0]
	want := append([]int(nil), plan.Draws[1:spec.A+1]...)
	sort.Ints(want)
	if !reflect.DeepEqual(profile.Heights, want) || !reflect.DeepEqual(profile.Skipped, []int{target}) {
		t.Fatalf("heights %v skipped %v; want %v and [%d]", profile.Heights, profile.Skipped, want, target)
	}
	if stats.Skipped != 1 || stats.SkippedSets != 1 || stats.Selections != spec.A {
		t.Fatalf("stats = %+v", stats)
	}
	row := profileManifestRow(profile)
	if row[9] != strconv.Itoa(target) || strings.Contains(row[8], strconv.Itoa(target)) {
		t.Fatalf("manifest selected %q skipped %q", row[8], row[9])
	}
	// The set still has a relevant blocks, none of them the skipped one.
	data, err := profilesJSON(profiles)
	if err != nil {
		t.Fatal(err)
	}
	sets, err := parseQuerySets(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := evaluateFixture(t, blocks, 1, sets)[0].RelevantBlocks; got != spec.A {
		t.Fatalf("relevant_blocks = %d, want %d", got, spec.A)
	}
}

func TestProfileRandomFoundInRangeFails(t *testing.T) {
	blocks := profileFixtureBlocks(10)
	spec := profileSpec{W: 3, A: 0, Distribution: "none", SeedIndex: 0}
	plan, err := planProfile(spec, 7, 1000, 1009, testProfileWindow)
	if err != nil {
		t.Fatal(err)
	}
	// Plant one of the planned random scripts as an output of block 1005.
	tx := &blocks[5].Transactions[0]
	tx.Outputs = append(tx.Outputs, ExtractedOutput{Index: 3, ScriptPubKeyHex: fmt.Sprintf("%x", plan.Randoms[1])})
	_, _, err = generateProfiles([]profileSpec{spec}, 7, 1000, 1009, testProfileWindow, profileCandidatesPerBlock, fixtureReader(blocks))
	if err == nil || !strings.Contains(err.Error(), "block 1005") {
		t.Fatalf("err = %v; want error naming block 1005", err)
	}
}

func TestGeneratedProfilesEndToEnd(t *testing.T) {
	blocks := profileFixtureBlocks(20)
	profiles := generateTestProfiles(t, blocks, testProfileSpecs, 7)
	data, err := profilesJSON(profiles)
	if err != nil {
		t.Fatal(err)
	}
	sets, err := parseQuerySets(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 4} {
		stats := evaluateFixture(t, blocks, n, sets)
		for i, profile := range profiles {
			if stats[i].Name != profile.Spec.name() || stats[i].RelevantBlocks != profile.Spec.A || stats[i].W != profile.Spec.W {
				t.Fatalf("N=%d %s: relevant_blocks %d w %d, want a=%d w=%d", n, stats[i].Name,
					stats[i].RelevantBlocks, stats[i].W, profile.Spec.A, profile.Spec.W)
			}
		}
	}
}

func TestProfileOutputFiles(t *testing.T) {
	blocks := profileFixtureBlocks(20)
	profiles := generateTestProfiles(t, blocks, testProfileSpecs, 7)
	dir := t.TempDir()
	jsonPath, manifestPath := filepath.Join(dir, "profiles.json"), filepath.Join(dir, "manifest.csv")
	data, err := profilesJSON(profiles)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeNewFile(jsonPath, data); err != nil {
		t.Fatal(err)
	}
	if err := writeNewFile(jsonPath, data); err == nil {
		t.Fatal("writeNewFile overwrote an existing file")
	}
	if err := writeProfileManifest(manifestPath, profiles); err != nil {
		t.Fatal(err)
	}
	if err := writeProfileManifest(manifestPath, profiles); err == nil {
		t.Fatal("writeProfileManifest overwrote an existing file")
	}
	file, err := os.Open(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(file).ReadAll()
	file.Close()
	if err != nil || len(records) != len(profiles)+1 || !reflect.DeepEqual(records[0], profileManifestHeader) {
		t.Fatalf("manifest = %v, %v", records, err)
	}
	for i, profile := range profiles {
		row := records[i+1]
		if row[0] != profile.Spec.name() {
			t.Fatalf("row %d name %s", i, row[0])
		}
		if profile.Spec.Distribution != "clustered" && (row[6] != "" || row[7] != "") {
			t.Fatalf("%s: window columns %q %q, want empty", row[0], row[6], row[7])
		}
		if got := strings.Count(row[8], ";"); profile.Spec.A > 0 && got != profile.Spec.A-1 {
			t.Fatalf("%s: selected_heights %q", row[0], row[8])
		}
	}
	if err := runProfileGeneration(dir, 1000, 1019, 7, jsonPath, ""); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("runProfileGeneration over existing file: %v", err)
	}
	if err := checkProfileFlags("", true, false); err == nil {
		t.Fatal("-profiles-manifest without -generate-profiles accepted")
	}
	if err := checkProfileFlags("p.json", false, false); err == nil {
		t.Fatal("online -generate-profiles accepted")
	}
	if err := checkProfileFlags("p.json", true, true); err == nil {
		t.Fatal("-generate-profiles with other modes accepted")
	}
}
