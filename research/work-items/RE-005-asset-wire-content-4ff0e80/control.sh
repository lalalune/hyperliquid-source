set -eu
p=research/work-items/RE-005-compact-finalize-50d61a0
sed '/^build$/i sed -i "s/pub a: AssetWire,/pub a: u32,/;s/a: AssetWire(asset),/a: asset,/" "$t/action/src/types.rs"' "$p/build.sh" | bash -se -- fin28bare
