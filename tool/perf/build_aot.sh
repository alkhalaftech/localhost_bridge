#!/bin/bash
# build_aot.sh <revision> [output-path]
#
# Builds the harness host (tool/perf/server.dart) as an AOT executable
# against one revision of this repository. The library source is exported
# with git archive into a scratch tree outside the repository, so every
# revision measures from byte-identical host code and the working tree
# stays untouched. The output path is deterministic: perf-build/server-
# <short-sha>.exe relative to the repository root.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: build_aot.sh <revision> [output-path]" >&2
  exit 2
fi

rev=$1
repo=$(git rev-parse --show-toplevel)
sha=$(git -C "$repo" rev-parse --short "$rev^{commit}")
out=${2:-"$repo/perf-build/server-$sha.exe"}

scratch="${RUNNER_TEMP:-/tmp}/perf-host-tree-$sha"
rm -rf "$scratch"
mkdir -p "$scratch/pkg" "$scratch/srv/bin"

git -C "$repo" archive "$sha" | tar -x -C "$scratch/pkg"

# A standalone package that depends on nothing but the checkout itself:
# the library under test is a path dependency, so no resolution can pull
# anything from outside the two measured inputs.
cat > "$scratch/srv/pubspec.yaml" <<PUBSPEC
name: perf_host
publish_to: none
environment:
  sdk: ^3.8.0
dependencies:
  localhost_bridge:
    path: ../pkg
PUBSPEC

cp "$repo/tool/perf/server.dart" "$scratch/srv/bin/server.dart"

cd "$scratch/srv"
dart pub get
mkdir -p "$(dirname "$out")"
dart compile exe bin/server.dart -o "$out"
echo "host for $sha built: $out"
