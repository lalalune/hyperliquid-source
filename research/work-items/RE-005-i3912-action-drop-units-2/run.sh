#!/bin/bash
# run.sh PREFIX DEPS: the five configurations and two controls.
set -euo pipefail
p=$(dirname "$0")
prefix=$1
deps=$2
b() { bash "$p/build.sh" "$prefix$1" "$deps" "${@:2}"; }
payloads=(deploy::UnvalidatedAnnotation payloads::SendAssetAction deploy::Hip3StarProxyOperation
    deploy::RegisterAssetRequest deploy::RegisterAssetRequest2)
b payloads-7 7 asset_set "${payloads[@]}"
b payloads-8 8 asset_set "${payloads[@]}"
b raw-set 7 asset_set holder heavy_raw_vec
b raw 7 holder heavy_raw_vec
b builder 6 asset_set holder types::OrderBuilderInfo 'Option<types::OrderBuilderInfo>'
b control-raw 7 asset_set holder
b control-builder 6 asset_set holder
