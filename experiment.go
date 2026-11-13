package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcutil/gcs"
)

// filterConfig is one P:M pair for top-level filters.
type filterConfig struct {
	P uint8  `json:"p"`
	M uint64 `json:"m"`
}

// parseGroupParams reads -group-params, a comma-separated list of P:M pairs.
func parseGroupParams(value string) ([]filterConfig, error) {
	var configs []filterConfig
	seen := make(map[filterConfig]bool)
	for _, part := range strings.Split(value, ",") {
		fields := strings.Split(strings.TrimSpace(part), ":")
		if len(fields) != 2 {
			return nil, fmt.Errorf("-group-params: %q is not P:M", part)
		}
		p, err := strconv.Atoi(fields[0])
		if err != nil {
			return nil, fmt.Errorf("-group-params: P in %q: %w", part, err)
		}
		m, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("-group-params: M in %q: %w", part, err)
		}
		if p < 1 || p > 32 {
			return nil, fmt.Errorf("-group-params: P must be between 1 and 32, got %d", p)
		}
		if m == 0 {
			return nil, fmt.Errorf("-group-params: M must be > 0")
		}
		config := filterConfig{P: uint8(p), M: m}
		if seen[config] {
			return nil, fmt.Errorf("-group-params: pair %d:%d appears more than once", p, m)
		}
		seen[config] = true
		configs = append(configs, config)
	}
	return configs, nil
}

// resolveFilterConfigs returns the top-level filter parameters of a run:
// the -group-params list, or the single pair from -group-p/-group-m
// (BIP158 for N=1), with the same checks as filterParams.
func resolveFilterConfigs(groupSize, groupP int, groupM uint64, groupPMSet bool, groupParams string) ([]filterConfig, error) {
	if groupParams == "" {
		p, m, err := filterParams(groupSize, groupP, groupM, groupPMSet)
		if err != nil {
			return nil, err
		}
		return []filterConfig{{P: p, M: m}}, nil
	}
	if groupPMSet {
		return nil, fmt.Errorf("-group-params cannot be combined with -group-p or -group-m")
	}
	if groupSize == 1 {
		return nil, fmt.Errorf("-group-params applies only to -group-size > 1; N=1 always uses BIP158 P=%d, M=%d", bip158P, bip158M)
	}
	return parseGroupParams(groupParams)
}

func formatConfigs(configs []filterConfig) string {
	parts := make([]string, len(configs))
	for i, config := range configs {
		parts[i] = fmt.Sprintf("%d:%d", config.P, config.M)
	}
	return strings.Join(parts, ",")
}

// medianDuration returns the median; for an even count, the mean of the two
// middle values. It returns 0 for no values.
func medianDuration(values []time.Duration) time.Duration {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

// experiment evaluates every query set against every filter configuration in
// one pass. Per group, construction and queries run warmup+repeats times;
// measurements come from the first repetition and later repetitions must
// reproduce it exactly. Times are summed over the range per repetition.
type experiment struct {
	groupSize       int
	configs         []filterConfig
	sets            []querySet
	index           map[string][]int
	warmup, repeats int
	stats           [][]setStats        // [config][set]
	groupBuild      []time.Duration     // [repetition]
	blockBuild      []time.Duration     // [repetition]
	level1, level2  [][][]time.Duration // [repetition][config][set]
	level1Total     []time.Duration     // [repetition]
	level2Total     []time.Duration     // [repetition]; a shared level-2 call counts once
	level2Calls     int                 // level-2 MatchAny calls in the first repetition
}

func newExperiment(groupSize int, configs []filterConfig, sets []querySet, warmup, repeats int) (*experiment, error) {
	if repeats < 1 || warmup < 0 {
		return nil, fmt.Errorf("need -timing-repeats >= 1 and -timing-warmup >= 0")
	}
	if groupSize == 1 && len(configs) != 1 {
		return nil, fmt.Errorf("N=1 uses exactly one filter configuration")
	}
	reps := warmup + repeats
	e := &experiment{groupSize: groupSize, configs: configs, sets: sets, index: buildElementIndex(sets),
		warmup: warmup, repeats: repeats, groupBuild: make([]time.Duration, reps), blockBuild: make([]time.Duration, reps),
		level1Total: make([]time.Duration, reps), level2Total: make([]time.Duration, reps)}
	e.stats = make([][]setStats, len(configs))
	for c := range configs {
		e.stats[c] = make([]setStats, len(sets))
		for s, set := range sets {
			e.stats[c][s].Name, e.stats[c][s].W = set.Name, len(set.Elements)
		}
	}
	for _, levels := range []*[][][]time.Duration{&e.level1, &e.level2} {
		*levels = make([][][]time.Duration, reps)
		for r := range *levels {
			(*levels)[r] = make([][]time.Duration, len(configs))
			for c := range configs {
				(*levels)[r][c] = make([]time.Duration, len(sets))
			}
		}
	}
	return e, nil
}

// groupResult is what main prints and writes to -csv for one group.
type groupResult struct {
	Elements BasicElements
	Filters  [][]byte // per configuration; for N=1 the block's BIP158 filter
}

func equalByteSlices(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if string(a[i]) != string(b[i]) {
			return false
		}
	}
	return true
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// evaluateGroup builds, queries and classifies one group for every
// configuration and query set.
func (e *experiment) evaluateGroup(group compactGroup) (groupResult, error) {
	grouped := e.groupSize > 1
	n := len(group.Blocks)
	result := groupResult{Elements: compactGroupElements(group)}
	var blockBytes [][]byte
	topFilters := make([]*gcs.Filter, len(e.configs))
	var topKey [gcs.KeySize]byte
	blockFilters := make([]*gcs.Filter, n)
	blockKeys := make([][gcs.KeySize]byte, n)
	relevant := make([][]bool, n)
	positives := make([][]bool, len(e.sets))  // [set][config], first repetition
	candidates := make([][]bool, len(e.sets)) // [set][block], first repetition
	for r := 0; r < e.warmup+e.repeats; r++ {
		groupFilters := make([][]byte, len(e.configs))
		if grouped {
			start := time.Now()
			for c, config := range e.configs {
				filter, err := buildGroupedFilterFor(group.StartHeight, group.EndHeight, group.ids(), e.groupSize,
					result.Elements.Elements, config.P, config.M)
				if err != nil {
					return result, err
				}
				groupFilters[c] = filter
			}
			e.groupBuild[r] += time.Since(start)
		}
		start := time.Now()
		perBlock := make([][]byte, n)
		for i, block := range group.Blocks {
			filter, err := buildBasicFilterFromElements(block.Hash, block.Elements.Elements)
			if err != nil {
				return result, fmt.Errorf("block %d: build BIP158 filter: %w", block.Height, err)
			}
			perBlock[i] = filter
		}
		e.blockBuild[r] += time.Since(start)
		if !grouped {
			groupFilters[0] = perBlock[0]
		}
		if r == 0 {
			result.Filters, blockBytes = groupFilters, perBlock
			if err := e.prepare(group, grouped, groupFilters, perBlock, topFilters, &topKey, blockFilters, blockKeys, relevant); err != nil {
				return result, err
			}
		} else if !equalByteSlices(groupFilters, result.Filters) || !equalByteSlices(perBlock, blockBytes) {
			return result, fmt.Errorf("group %d-%d: repetition %d built different filter bytes", group.StartHeight, group.EndHeight, r)
		}
		for s, set := range e.sets {
			positive := make([]bool, len(e.configs))
			anyPositive := !grouped
			if grouped {
				for c, config := range e.configs {
					start := time.Now()
					matched, err := filterMatchAny(topFilters[c], config.M, topKey, set.Elements)
					elapsed := time.Since(start)
					e.level1[r][c][s] += elapsed
					e.level1Total[r] += elapsed
					if err != nil {
						return result, fmt.Errorf("query set %q: group filter: %w", set.Name, err)
					}
					positive[c] = matched
					anyPositive = anyPositive || matched
				}
			} else {
				positive[0] = true // N=1: every block filter is queried
			}
			blockMatches := make([]bool, n)
			if anyPositive {
				// One call per block, whatever the number of positive
				// configurations; no early termination.
				for i, block := range group.Blocks {
					start := time.Now()
					matched, err := filterMatchAny(blockFilters[i], bip158M, blockKeys[i], set.Elements)
					elapsed := time.Since(start)
					if err != nil {
						return result, fmt.Errorf("query set %q: block %d filter: %w", set.Name, block.Height, err)
					}
					if r == 0 {
						e.level2Calls++
					}
					e.level2Total[r] += elapsed
					for c := range e.configs {
						if positive[c] {
							e.level2[r][c][s] += elapsed
						}
					}
					blockMatches[i] = matched
				}
			}
			if r == 0 {
				positives[s], candidates[s] = positive, blockMatches
			} else if !equalBools(positive, positives[s]) || !equalBools(blockMatches, candidates[s]) {
				return result, fmt.Errorf("group %d-%d: repetition %d gave different query results for set %q",
					group.StartHeight, group.EndHeight, r, set.Name)
			}
		}
	}
	for c := range e.configs {
		for s := range e.sets {
			outcomes := make([]blockOutcome, n)
			for i, block := range group.Blocks {
				outcomes[i] = blockOutcome{Height: block.Height, Size: block.Size, FilterBytes: len(blockBytes[i]),
					Candidate: candidates[s][i], Relevant: relevant[i][s]}
			}
			if err := e.stats[c][s].addGroup(grouped, len(result.Filters[c]), positives[s][c], outcomes); err != nil {
				return result, err
			}
		}
	}
	return result, nil
}

// prepare decodes the first repetition's filters, derives their keys and the
// ground truth; none of this is timed.
func (e *experiment) prepare(group compactGroup, grouped bool, groupFilters, perBlock [][]byte, topFilters []*gcs.Filter,
	topKey *[gcs.KeySize]byte, blockFilters []*gcs.Filter, blockKeys [][gcs.KeySize]byte, relevant [][]bool) error {
	if grouped {
		for c, config := range e.configs {
			filter, err := gcs.FromNBytes(config.P, config.M, groupFilters[c])
			if err != nil {
				return fmt.Errorf("decode group filter: %w", err)
			}
			topFilters[c] = filter
		}
		key, err := experimentalGroupKeyFor(group.StartHeight, group.EndHeight, group.ids(), e.groupSize)
		if err != nil {
			return err
		}
		*topKey = key
	}
	for i, block := range group.Blocks {
		filter, err := gcs.FromNBytes(bip158P, bip158M, perBlock[i])
		if err != nil {
			return fmt.Errorf("block %d: decode BIP158 filter: %w", block.Height, err)
		}
		key, err := basicFilterKey(block.Hash)
		if err != nil {
			return fmt.Errorf("block %d: %w", block.Height, err)
		}
		blockFilters[i], blockKeys[i] = filter, key
		relevant[i] = relevantSets(e.index, block.Elements.Elements, len(e.sets))
	}
	return nil
}

// runTiming holds the medians reported for a whole run.
type runTiming struct {
	ConstructGroup, ConstructBlock time.Duration
	Level1, Level2                 time.Duration
	Repeats, Warmup                int
}

// finish sets every set's query times to the median over the timed
// repetitions and returns the run's construction and query medians.
func (e *experiment) finish() runTiming {
	measured := func(values []time.Duration) time.Duration { return medianDuration(values[e.warmup:]) }
	for c := range e.configs {
		for s := range e.sets {
			level1 := make([]time.Duration, 0, e.repeats)
			level2 := make([]time.Duration, 0, e.repeats)
			for r := e.warmup; r < e.warmup+e.repeats; r++ {
				level1 = append(level1, e.level1[r][c][s])
				level2 = append(level2, e.level2[r][c][s])
			}
			e.stats[c][s].QueryLevel1, e.stats[c][s].QueryLevel2 = medianDuration(level1), medianDuration(level2)
		}
	}
	return runTiming{ConstructGroup: measured(e.groupBuild), ConstructBlock: measured(e.blockBuild),
		Level1: measured(e.level1Total), Level2: measured(e.level2Total), Repeats: e.repeats, Warmup: e.warmup}
}

// resultsHeader is setStats.row's columns followed by the run's timing columns.
var resultsHeader = []string{"group_size", "p", "m", "start_height", "end_height", "set_name", "w",
	"B", "G", "G_plus", "r_G", "Q_G", "Q_B", "C_group", "C_level2", "C_filter", "C_filter_baseline",
	"relevant_groups", "FP_G", "relevant_blocks", "candidate_blocks", "FP_B",
	"C_blocks_true", "C_blocks_false", "C_comm", "query_ns_level1", "query_ns_level2",
	"construct_ns_group", "construct_ns_block", "timing_repeats"}

func resultsRow(s *setStats, groupSize int, p uint8, m uint64, start, end int, timing runTiming) []string {
	return append(s.row(groupSize, p, m, start, end), strconv.FormatInt(timing.ConstructGroup.Nanoseconds(), 10),
		strconv.FormatInt(timing.ConstructBlock.Nanoseconds(), 10), strconv.Itoa(timing.Repeats))
}

// buildFacts is what the binary knows about how it was built.
type buildFacts struct {
	GoVersion      string
	Revision       string
	HasVCS         bool
	Modified       bool
	BtcutilVersion string
}

func buildFactsFrom(info *debug.BuildInfo) buildFacts {
	var facts buildFacts
	if info == nil {
		return facts
	}
	facts.GoVersion = info.GoVersion
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			facts.Revision, facts.HasVCS = setting.Value, true
		case "vcs.modified":
			facts.Modified = setting.Value == "true"
		}
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/btcsuite/btcd/btcutil" {
			facts.BtcutilVersion = dep.Version
		}
	}
	return facts
}

// checkBuildFacts refuses binaries without VCS information or built from a
// modified tree, unless allowDirty is set.
func checkBuildFacts(facts buildFacts, allowDirty bool) error {
	if allowDirty {
		return nil
	}
	if !facts.HasVCS {
		return fmt.Errorf("binary has no VCS information; build it with go build inside the repository or pass -allow-dirty")
	}
	if facts.Modified {
		return fmt.Errorf("binary was built from a modified working tree (commit %s); commit first or pass -allow-dirty", facts.Revision)
	}
	return nil
}

type hardwareFacts struct {
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Kernel     string `json:"kernel"`
	CPUModel   string `json:"cpu_model"`
	CPUCount   int    `json:"cpu_count"`
	MemTotalKB int64  `json:"mem_total_kb"`
}

// readHardwareFacts reads the platform from the Go runtime and /proc.
func readHardwareFacts() hardwareFacts {
	facts := hardwareFacts{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUCount: runtime.NumCPU()}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		facts.Kernel = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if name, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == "model name" {
				facts.CPUModel = strings.TrimSpace(value)
				break
			}
		}
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "MemTotal:" {
				facts.MemTotalKB, _ = strconv.ParseInt(fields[1], 10, 64)
			}
		}
	}
	return facts
}

type runManifest struct {
	Commit          string         `json:"commit"`
	VCSModified     bool           `json:"vcs_modified"`
	AllowDirty      bool           `json:"allow_dirty"`
	GoVersion       string         `json:"go_version"`
	BtcutilVersion  string         `json:"btcutil_version"`
	CoreVersion     string         `json:"bitcoin_core_version"`
	Hardware        hardwareFacts  `json:"hardware"`
	Args            []string       `json:"args"`
	StartHeight     int            `json:"start_height"`
	EndHeight       int            `json:"end_height"`
	GroupSize       int            `json:"group_size"`
	FilterParams    []filterConfig `json:"filter_params"`
	TimingWarmup    int            `json:"timing_warmup"`
	TimingRepeats   int            `json:"timing_repeats"`
	QuerySets       string         `json:"query_sets"`
	QuerySetsSHA256 string         `json:"query_sets_sha256"`
	StartedAt       string         `json:"started_at"`
	FinishedAt      string         `json:"finished_at"`
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// ensureAbsent fails if path already exists, so long runs stop before work.
func ensureAbsent(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists; not overwriting it", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func writeRunManifest(path string, manifest runManifest) error {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return writeNewFile(path, append(data, '\n'))
}
