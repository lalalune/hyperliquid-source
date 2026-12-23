#!/bin/bash
set -eu
d="$A/target/debug/deps"
src="$A/before/src/evm-rpc/src/lib.rs"
args=()
for dep in evm global_constants node115_block_number_text node115_raw_response_translation node115_storage_key_builder zmij; do
  matches=("$d"/lib"$dep"-*.rlib)
  args+=(--extern "$dep=${matches[0]}")
done
rustc +1.95.0 --edition=2021 --crate-name evm_rpc --crate-type lib -L dependency="$d" "${args[@]}" "$src" -o "$A/before/libevm_rpc.rlib"
{
  echo 'use evm_rpc::{InMemoryEvmRpcBackend, EvmRpcServer, ExpensiveCallLimiter};'
  echo 'use global_constants::ChainName;'
  echo '#[test]'
  sed -n '/^fn zero_budget_precedes_archive_error/,$p' "$A/trial/src/evm-rpc/tests/get_logs_scan_115.rs"
} > "$A/regression.rs"
for stage in before after; do
  if [ "$stage" = before ]; then
    rlib="$A/before/libevm_rpc.rlib"
  else
    rlib=$(ls "$d"/libevm_rpc-*.rlib)
  fi
  rustc +1.95.0 --edition=2021 --test -L dependency="$d" --extern evm_rpc="$rlib" --extern global_constants="$(ls "$d"/libglobal_constants-*.rlib)" "$A/regression.rs" -o "$A/test-$stage"
  rc=0
  "$A/test-$stage" > "$A/test-$stage.log" 2>&1 || rc=$?
  echo "$stage exit $rc"
  cat "$A/test-$stage.log"
  if [ "$stage" = before ]; then test "$rc" = 101 && grep -q 'invalid block range' "$A/test-$stage.log"; else test "$rc" = 0; fi
done
