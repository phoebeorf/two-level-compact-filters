package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// Section 6.4: a clustered profile's blocks lie within about one week.
	profileWindow = 1008
	// Candidate elements kept per selected block for the uniqueness check.
	profileCandidatesPerBlock = 512
)

// profileSpec identifies one client profile instance from Section 6.4.
type profileSpec struct {
	W            int
	A            int
	Distribution string // "none" (a = 0), "clustered" or "dispersed"
	SeedIndex    int
}

func (s profileSpec) name() string {
	return fmt.Sprintf("w%d-a%d-%s-s%d", s.W, s.A, s.Distribution, s.SeedIndex)
}

// profileSpecs returns the 15 Section 6.4 profiles with 5 seeds each, in a
// fixed order: w, then a, then distribution, then seed index.
func profileSpecs() []profileSpec {
	var specs []profileSpec
	for _, w := range []int{10, 100, 1000} {
		for _, a := range []int{0, 5, 50, 500} {
			if a > w {
				continue
			}
			distributions := []string{"clustered", "dispersed"}
			if a == 0 {
				distributions = []string{"none"}
			}
			for _, distribution := range distributions {
				for seed := 0; seed < 5; seed++ {
					specs = append(specs, profileSpec{W: w, A: a, Distribution: distribution, SeedIndex: seed})
				}
			}
		}
	}
	return specs
}

// profileRNGSeed derives a set's own seed from the base seed and the set's
// description only, so a set does not change when others are added or removed.
func profileRNGSeed(base uint64, spec profileSpec) uint64 {
	digest := sha256.Sum256([]byte(fmt.Sprintf("profile/%d/w%d/a%d/%s/s%d",
		base, spec.W, spec.A, spec.Distribution, spec.SeedIndex)))
	return binary.BigEndian.Uint64(digest[:8])
}

// plannedProfile is a profile before element selection: its seed, window,
// drawn heights (a plus spares, in draw order) and random P2WPKH scripts.
type plannedProfile struct {
	Spec        profileSpec
	RNGSeed     uint64
	WindowStart int // -1 unless clustered
	WindowEnd   int // -1 unless clustered
	Draws       []int
	Randoms     [][]byte
}

type generatedProfile struct {
	plannedProfile
	Heights  []int    // the a selected heights, ascending
	Skipped  []int    // drawn heights without a unique candidate, ascending
	Elements [][]byte // one unique script per selected block, then the randoms
}

// profileSpares is the number of spare heights drawn for a profile with
// activity a: max(5, ceil(a/10)), or none when a = 0.
func profileSpares(a int) int {
	if a == 0 {
		return 0
	}
	return max(5, (a+9)/10)
}

// drawHeights draws n distinct heights uniformly from first..first+count-1,
// in draw order.
func drawHeights(rng *rand.Rand, first, count, n int) []int {
	chosen := make(map[int]bool, n)
	heights := make([]int, 0, n)
	for len(heights) < n {
		height := first + rng.IntN(count)
		if !chosen[height] {
			chosen[height] = true
			heights = append(heights, height)
		}
	}
	return heights
}

// randomP2WPKH returns a script of the form 0x00 0x14 followed by 20 random bytes.
func randomP2WPKH(rng *rand.Rand) []byte {
	var buf [24]byte
	for i := 0; i < len(buf); i += 8 {
		binary.LittleEndian.PutUint64(buf[i:], rng.Uint64())
	}
	return append([]byte{0x00, 0x14}, buf[:20]...)
}

// planProfile chooses a set's window, heights and random scripts from its own RNG.
func planProfile(spec profileSpec, base uint64, start, end, window int) (plannedProfile, error) {
	plan := plannedProfile{Spec: spec, RNGSeed: profileRNGSeed(base, spec), WindowStart: -1, WindowEnd: -1}
	if spec.W <= 0 || spec.A < 0 || spec.A > spec.W {
		return plan, fmt.Errorf("profile %s: need 0 <= a <= w and w > 0", spec.name())
	}
	rng := rand.New(rand.NewPCG(plan.RNGSeed, 0))
	span := end - start + 1
	switch spec.Distribution {
	case "none":
		if spec.A != 0 {
			return plan, fmt.Errorf("profile %s: distribution none needs a = 0", spec.name())
		}
	case "clustered":
		if spec.A == 0 || span < window || spec.A > window {
			return plan, fmt.Errorf("profile %s: clustered needs 0 < a <= window %d <= range %d", spec.name(), window, span)
		}
		plan.WindowStart = start + rng.IntN(span-window+1)
		plan.WindowEnd = plan.WindowStart + window - 1
		plan.Draws = drawHeights(rng, plan.WindowStart, window, spec.A+min(profileSpares(spec.A), window-spec.A))
	case "dispersed":
		if spec.A == 0 || spec.A > span {
			return plan, fmt.Errorf("profile %s: dispersed needs 0 < a <= range %d", spec.name(), span)
		}
		plan.Draws = drawHeights(rng, start, span, spec.A+min(profileSpares(spec.A), span-spec.A))
	default:
		return plan, fmt.Errorf("profile %s: unknown distribution", spec.name())
	}
	seen := make(map[string]bool)
	for len(plan.Randoms) < spec.W-spec.A {
		script := randomP2WPKH(rng)
		if !seen[string(script)] {
			seen[string(script)] = true
			plan.Randoms = append(plan.Randoms, script)
		}
	}
	return plan, nil
}

// candidateOrder shuffles a block's elements with an RNG derived from the
// set's seed and the height, and keeps the first limit of them. The kept
// candidates are copied to a new slice, so the block's full element list is
// not retained.
func candidateOrder(rngSeed uint64, height int, elements [][]byte, limit int) [][]byte {
	order := append([][]byte(nil), elements...)
	rng := rand.New(rand.NewPCG(rngSeed, uint64(height)))
	rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	if len(order) > limit {
		kept := make([][]byte, limit)
		copy(kept, order[:limit])
		order = kept
	}
	return order
}

type profileRunStats struct {
	Sets           int // sets planned
	Drawn          int // drawn (set, block) pairs, spares included
	Selections     int // finally selected (set, block) pairs
	Skipped        int // drawn heights skipped for lack of a unique candidate
	SkippedSets    int // sets with at least one skipped height
	DistinctBlocks int // blocks read in pass 1
	Candidates     int // distinct candidate scripts counted in pass 2
	Unique         int // candidates that occur in exactly one block of the range
	MaxPosition    int // largest 1-based position (in seed order) of a chosen candidate
	Randoms        int // random P2WPKH scripts checked in pass 2
	Pass1, Pass2   time.Duration
}

// generateProfiles plans every set, reads only the selected blocks for
// candidates (pass 1), counts the candidates and looks for the random scripts
// over the whole range (pass 2), and picks for each set the first a drawn
// heights, in draw order, that have a candidate occurring in exactly one
// block; skipped heights are recorded. Too few such heights, or a random
// script found in the range, is an error. On error the stats so far are returned.
func generateProfiles(specs []profileSpec, base uint64, start, end, window, perBlock int,
	read func(int) (ExtractedBlock, error)) ([]generatedProfile, profileRunStats, error) {
	stats := profileRunStats{Sets: len(specs)}
	plans := make([]plannedProfile, len(specs))
	selections := make(map[int][]int) // height -> indices of the sets selecting it
	for i, spec := range specs {
		plan, err := planProfile(spec, base, start, end, window)
		if err != nil {
			return nil, stats, err
		}
		plans[i] = plan
		for _, height := range plan.Draws {
			selections[height] = append(selections[height], i)
		}
		stats.Drawn += len(plan.Draws)
	}

	pass1 := time.Now()
	heights := make([]int, 0, len(selections))
	for height := range selections {
		heights = append(heights, height)
	}
	sort.Ints(heights)
	candidates := make([]map[int][][]byte, len(plans)) // set -> height -> ordered candidates
	for i := range candidates {
		candidates[i] = make(map[int][][]byte)
	}
	counts := make(map[string]int) // candidate script -> number of blocks containing it
	for _, height := range heights {
		block, err := read(height)
		if err != nil {
			return nil, stats, err
		}
		elements, err := collectBlockBasicElements(block)
		if err != nil {
			return nil, stats, err
		}
		for _, i := range selections[height] {
			order := candidateOrder(plans[i].RNGSeed, height, elements.Elements, perBlock)
			candidates[i][height] = order
			for _, script := range order {
				counts[string(script)] = 0
			}
		}
	}
	stats.DistinctBlocks, stats.Candidates = len(heights), len(counts)
	stats.Pass1 = time.Since(pass1)

	randoms := make(map[string]int) // random script -> first height where found, or -1
	for _, plan := range plans {
		for _, script := range plan.Randoms {
			randoms[string(script)] = -1
		}
	}
	stats.Randoms = len(randoms)

	pass2 := time.Now()
	for height := start; height <= end; height++ {
		block, err := read(height)
		if err != nil {
			return nil, stats, err
		}
		elements, err := collectBlockBasicElements(block)
		if err != nil {
			return nil, stats, err
		}
		for _, script := range elements.Elements {
			if count, ok := counts[string(script)]; ok {
				counts[string(script)] = count + 1
			}
			if found, ok := randoms[string(script)]; ok && found < 0 {
				randoms[string(script)] = height
			}
		}
		if height == end {
			break
		}
	}
	stats.Pass2 = time.Since(pass2)
	for _, count := range counts {
		if count == 1 {
			stats.Unique++
		}
	}

	profiles := make([]generatedProfile, len(plans))
	for i, plan := range plans {
		for _, script := range plan.Randoms {
			if found := randoms[string(script)]; found >= 0 {
				return nil, stats, fmt.Errorf("profile %s: random P2WPKH %x occurs in block %d", plan.Spec.name(), script, found)
			}
		}
		profile := generatedProfile{plannedProfile: plan}
		type pick struct {
			height int
			script []byte
		}
		var picks []pick
		for _, height := range plan.Draws {
			if len(picks) == plan.Spec.A {
				break
			}
			var chosen []byte
			for position, script := range candidates[i][height] {
				if counts[string(script)] == 1 {
					chosen = script
					if position+1 > stats.MaxPosition {
						stats.MaxPosition = position + 1
					}
					break
				}
			}
			if chosen == nil {
				profile.Skipped = append(profile.Skipped, height)
				stats.Skipped++
				continue
			}
			picks = append(picks, pick{height, chosen})
		}
		if len(profile.Skipped) > 0 {
			stats.SkippedSets++
		}
		sort.Ints(profile.Skipped)
		if len(picks) < plan.Spec.A {
			without := make([]string, len(profile.Skipped))
			for j, height := range profile.Skipped {
				without[j] = fmt.Sprintf("block %d", height)
			}
			return nil, stats, fmt.Errorf("profile %s: %d of %d drawn blocks have a candidate unique in %d-%d, need %d; no unique candidate in %s",
				plan.Spec.name(), len(picks), len(plan.Draws), start, end, plan.Spec.A, strings.Join(without, ", "))
		}
		sort.Slice(picks, func(a, b int) bool { return picks[a].height < picks[b].height })
		for _, p := range picks {
			profile.Heights = append(profile.Heights, p.height)
			profile.Elements = append(profile.Elements, p.script)
		}
		stats.Selections += len(picks)
		profile.Elements = append(profile.Elements, plan.Randoms...)
		profiles[i] = profile
	}
	return profiles, stats, nil
}

// checkProfileFlags allows -generate-profiles only offline and on its own.
func checkProfileFlags(profilesPath string, offline, otherModes bool) error {
	switch {
	case profilesPath == "":
		return fmt.Errorf("-profiles-manifest needs -generate-profiles")
	case !offline:
		return fmt.Errorf("-generate-profiles works only with -offline")
	case otherModes:
		return fmt.Errorf("-generate-profiles cannot be combined with -query, -query-sets, -csv or -results-csv")
	}
	return nil
}

// writeNewFile writes data to a file that must not exist yet.
func writeNewFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	return file.Close()
}

// profilesJSON encodes the sets in the format that -query-sets reads.
func profilesJSON(profiles []generatedProfile) ([]byte, error) {
	type entry struct {
		Name     string   `json:"name"`
		Elements []string `json:"elements"`
	}
	entries := make([]entry, len(profiles))
	for i, profile := range profiles {
		entries[i].Name = profile.Spec.name()
		for _, element := range profile.Elements {
			entries[i].Elements = append(entries[i].Elements, hex.EncodeToString(element))
		}
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

var profileManifestHeader = []string{"name", "w", "a", "distribution", "seed_index", "rng_seed",
	"window_start", "window_end", "selected_heights", "skipped_heights"}

func joinHeights(heights []int) string {
	parts := make([]string, len(heights))
	for i, height := range heights {
		parts[i] = strconv.Itoa(height)
	}
	return strings.Join(parts, ";")
}

func profileManifestRow(profile generatedProfile) []string {
	windowStart, windowEnd := "", ""
	if profile.WindowStart >= 0 {
		windowStart, windowEnd = strconv.Itoa(profile.WindowStart), strconv.Itoa(profile.WindowEnd)
	}
	spec := profile.Spec
	return []string{spec.name(), strconv.Itoa(spec.W), strconv.Itoa(spec.A), spec.Distribution,
		strconv.Itoa(spec.SeedIndex), strconv.FormatUint(profile.RNGSeed, 10),
		windowStart, windowEnd, joinHeights(profile.Heights), joinHeights(profile.Skipped)}
}

func writeProfileManifest(path string, profiles []generatedProfile) error {
	table, err := createCSV(path, profileManifestHeader)
	if err != nil {
		return err
	}
	for _, profile := range profiles {
		if err := table.write(profileManifestRow(profile)); err != nil {
			table.close()
			return err
		}
	}
	return table.close()
}

// runProfileGeneration generates the Section 6.4 profiles from the cache.
// Output files are checked before the long passes and written at the end.
func runProfileGeneration(cacheDir string, start, end int, seed uint64, profilesPath, manifestPath string) error {
	for _, path := range []string{profilesPath, manifestPath} {
		if path == "" {
			continue
		}
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists; not overwriting it", path)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	read := func(height int) (ExtractedBlock, error) { return loadCachedOnly(cacheDir, height) }
	profiles, stats, err := generateProfiles(profileSpecs(), seed, start, end, profileWindow, profileCandidatesPerBlock, read)
	if err != nil {
		printProfileSummary(stats, start, end)
		return err
	}
	data, err := profilesJSON(profiles)
	if err != nil {
		return err
	}
	if err := writeNewFile(profilesPath, data); err != nil {
		return err
	}
	if manifestPath != "" {
		if err := writeProfileManifest(manifestPath, profiles); err != nil {
			return err
		}
	}
	printProfileSummary(stats, start, end)
	return nil
}

// printProfileSummary prints the counts and timings gathered so far; after
// an error some of them may still be zero.
func printProfileSummary(stats profileRunStats, start, end int) {
	fmt.Printf("Profiles: %d sets, %d selected blocks (%d drawn incl. spares, %d distinct read), %d candidates checked, %d random P2WPKH checked\n",
		stats.Sets, stats.Selections, stats.Drawn, stats.DistinctBlocks, stats.Candidates, stats.Randoms)
	fmt.Printf("Skipped heights without a unique candidate: %d in %d sets\n", stats.Skipped, stats.SkippedSets)
	fmt.Printf("Candidates unique in the range: %d of %d; latest chosen candidate position: %d of up to %d\n",
		stats.Unique, stats.Candidates, stats.MaxPosition, profileCandidatesPerBlock)
	fmt.Printf("Pass 1 (selected blocks): %s, pass 2 (range %d-%d): %s\n",
		stats.Pass1.Round(time.Millisecond), start, end, stats.Pass2.Round(time.Millisecond))
}
