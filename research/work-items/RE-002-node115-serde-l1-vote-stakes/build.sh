#!/usr/bin/env bash
# Compile the unchanged locked profile first. Replay with the bundled LLVM
# backend only after the source monomorph is known. No captured inputs here.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-"$packet/../../.."}" && pwd)
name=${1:?new work/json5 build name}
cd "$root"
sha256sum -c --quiet "$packet/inputs.sha256"
bash research/work-items/RE-008-staking-buffered-profile/build.sh "$name"
bash "$packet/lower.sh" "$root/work/json5/$name"
