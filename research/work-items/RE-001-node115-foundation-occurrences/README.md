# RE-001 Lock diagnostic occurrence counter

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` plus the Foundation changes. This follows the [lock-order investigation](../RE-001-node115-foundation-lock-order/README.md).

## Evidence

The acquisition at `0x15d3400` supplies the 19-byte string at `0x444a53` and line 95 for violations, line 109 for a duplicate. Release at `0x156f3b0` supplies line 103 for a bad pop. All three read a monotonic clock through `0x5c842e0`, pass the site and timestamp through slot `0x64e0a90`, and skip formatting on an absent count. The selected paths use slot `0x64df4b8` for output. The call slices and referenced Debug callbacks are checked in [verify.py](verify.py).

The complete 677-byte function at `0x1563d10` locks the lazy table at `0x64f01e0`. Its entry helper is `0x1554a90`. New sites start at one. The existing-row path calls `0x5c84210`, compares whole seconds to 3600 at `0x1563e7c` and replaces the timestamp only on reset. A backwards reading retains the old anchor. Count increment checks overflow with the location `base/src/u.rs:163:17`. The result selects powers of two. [Production and replay](../../../src/node115-base/src/occurrences/count.rs) share this code. Tests cover distinct keys, the last nanosecond before reset, exact reset, backwards time, overflow and concurrency.

The four 120-byte bounded Debug adapters refer to the held stack, violations, optional popped row and lock ID. They reach three generic Debug bodies and the earlier type-specific formatters, whose extents were rechecked separately. The report counts only the new FDEs. The shared bounded writer is in [limited_display.rs](../../../src/node115-base/src/limited_display.rs).

## Match limits

[Records](records.json) retain raw counts, ELF relocations and resolved destinations. Only four-byte displacement fields are masked. The replay checks the counter cell, initializer, Once vtable, hash table empty group, panic locations, formatter method slots, literals and call targets. The rehash callback is reached by the LEA at `0x15580d8`. Its 1383-byte parent at `0x1558050` remains unequal. The logging callers, full lock tables, transitive library callees and linked ELF remain open.

Production keeps the standard mutex and hash table with poison recovery. The isolated replay uses parking_lot 0.12.3, rustc-hash 2.1.0 and jemalloc for code generation. Agreement supports this specialization without establishing the original dependency graph. The hashbrown code comes from the Rust sysroot. New source is MIT. Dependency licenses remain with their respective authors. Only rebuilt tests execute.

## Offline reproduction

Use cached dependencies matching Cargo.lock. Run from the workspace root with Rust 1.95.0 and Python 3. Two independent output directories gave the [same results](validation.txt).

```bash
for n in a b; do
w=work/foundation-wave20-integrated
p=research/work-items/RE-001-node115-foundation-occurrences
export CARGO_TARGET_DIR="$PWD/$w/occ-deps-$n"
cargo +1.95.0 build -j2 --manifest-path "$p/Cargo.toml" --release --offline --locked
d=$CARGO_TARGET_DIR/release/deps
out=$w/occurrences-$n
mkdir -p "$out"
echo 'fn main(){ rate::retain(); }' > "$out/driver.rs"
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C save-temps --out-dir "$out" -L "dependency=$d")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C embed-bitcode=yes -C relocation-model=pic --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin --extern "rate=$out/librate.rlib" "$out/driver.rs"
 rustc +1.95.0 --test --edition=2024 -C opt-level=3 -C overflow-checks=yes -L "dependency=$d" --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" -o "$out/tests" "$p/lib.rs"
 "$out/tests"
 python3 -B "$p/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```
