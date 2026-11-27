#!/usr/bin/env bash
set -euo pipefail

site="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT

mkdir "$temp/occupied"
printf 'keep this file\n' > "$temp/occupied/keep"
if bash "$site/build.sh" "$temp/occupied" >/dev/null 2>&1; then
  printf 'site builder accepted a nonempty unmarked directory\n' >&2
  exit 1
fi
[[ "$(cat "$temp/occupied/keep")" == 'keep this file' ]]

ln -s "$temp/occupied" "$temp/linked"
if bash "$site/build.sh" "$temp/linked/" >/dev/null 2>&1; then
  printf 'site builder accepted a symlink output directory\n' >&2
  exit 1
fi
[[ -L "$temp/linked" && -f "$temp/occupied/keep" ]]

mkdir "$temp/generated"
bash "$site/build.sh" "$temp/generated"
[[ -s "$temp/generated/index.html" && -s "$temp/generated/.motd-generated-site" ]]
touch "$temp/generated/stale"
bash "$site/build.sh" "$temp/generated/"
[[ -s "$temp/generated/index.html" && ! -e "$temp/generated/stale" ]]
[[ ! -e "$temp/generated.motd-build-lock" ]]
