#!/usr/bin/env bash
# Runs the Chapter 6 experiments: one offline pass per group size N over the
# fixed interval, with all client profiles, the three group-filter parameter
# pairs for N > 1, one warm-up and five timed repetitions.
# Usage: scripts/run-experiments.sh <build-dir outside the repository>
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$(pwd)
if [ $# -ne 1 ]; then
	echo "usage: $0 <build-dir outside the repository>" >&2
	exit 2
fi
build_dir=$(realpath -m "$1")
case "$build_dir/" in
"$repo"/*) echo "build dir must be outside the repository" >&2; exit 2 ;;
esac
# Code must be committed; results/ and the prototype zip do not count.
if [ -n "$(git status --porcelain -- . ':(exclude)results' ':(exclude)two-level-compact-filters-prototype.zip')" ]; then
	echo "uncommitted code changes; commit them first:" >&2
	git status --short >&2
	exit 1
fi
start=903168
end=929375
params="19:784931,21:3139724,23:12558895"
sizes="1 4 16 64 256 1024 2016"
out=results/exp
for n in $sizes; do
	for f in "exp-n$n.csv" "exp-n$n-groups.csv" "exp-n$n.out" "exp-n$n.time" "exp-n$n.manifest.json"; do
		if [ -e "$out/$f" ]; then
			echo "$out/$f already exists; refusing to overwrite" >&2
			exit 1
		fi
	done
done
mkdir -p "$out" "$build_dir"
go build -o "$build_dir/filter" .
for n in $sizes; do
	group_params=()
	if [ "$n" -gt 1 ]; then
		group_params=(-group-params "$params")
	fi
	echo "N=$n: started $(date -u +%FT%TZ)"
	/usr/bin/time -v "$build_dir/filter" -offline -start "$start" -end "$end" -group-size "$n" "${group_params[@]}" \
		-query-sets results/profiles.json -timing-warmup 1 -timing-repeats 5 \
		-results-csv "$out/exp-n$n.csv" -csv "$out/exp-n$n-groups.csv" \
		-run-manifest "$out/exp-n$n.manifest.json" -core-version v31.1.0 \
		>"$out/exp-n$n.out" 2>"$out/exp-n$n.time"
	echo "N=$n: finished $(date -u +%FT%TZ)"
done
