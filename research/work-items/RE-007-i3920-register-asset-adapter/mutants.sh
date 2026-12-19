#!/bin/sh
# Rust mutation controls for the adapter replay: each edit of a temporary copy
# of src/dex-registry (the other crates are linked, not copied) must fail its
# replay of adapter.tsv.
set -u
root=$(pwd)
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
mkdir -p "$tmp/src"
ln -s "$root/research" "$tmp/research"
while IFS='|' read -r crate file test spec; do
  [ -z "$crate" ] && continue
  for d in "$root"/src/*; do
    name=$(basename "$d")
    rm -rf "$tmp/src/$name"
    if [ "$name" = "$crate" ]; then
      mkdir -p "$tmp/src/$name"
      (cd "$d" && tar cf - --exclude=./target .) | (cd "$tmp/src/$name" && tar xf -)
    else
      ln -s "$d" "$tmp/src/$name"
    fi
  done
  sed -i "$spec" "$tmp/$file"
  if cmp -s "$root/$file" "$tmp/$file"; then echo "MUTANT NOT APPLIED: $spec"; exit 1; fi
  if (cd "$tmp/src/$crate" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q $test >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $spec"; exit 1
  fi
  echo "killed ($crate): $spec -> $(grep -m1 -o "panicked at [^ ]*" "$tmp/log")"
done <<'LIST'
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_adapter_emulated|s/        4 => flag_7b8 != 0,/        4 => flag_7b9 != 0,/
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_adapter_emulated|s/        byte => byte < 3 || flag_7b9 != 0,/        byte => byte < 4 || flag_7b9 != 0,/
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_adapter_emulated|s/            Self::RegisterAsset => asset_byte.wrapping_add(asset_byte),/            Self::RegisterAsset => asset_byte,/
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_adapter_emulated|s/            1 => Some(Self::RegisterAsset2),/            1 => Some(Self::RegisterAsset),/
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_adapter_emulated|s/pub const DEPLOY_ACCOUNT_FALLBACK_RECORD_BYTE: u8 = 0;/pub const DEPLOY_ACCOUNT_FALLBACK_RECORD_BYTE: u8 = 4;/
LIST
rm -rf "$tmp"
