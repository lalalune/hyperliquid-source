# RE-010 #3925 vaults — fallible weight prepass

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
First probe on 90fca203e3b27057a46d4acb11ce03d95b28849d, replayed after
sync to 7e05474389aaeb867f52ba2a6fccee1cc4b642e3. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log records the missing diagnostic API. Previously
WeightChange::prepare_with_lookups required infallible i64 callbacks.
src/vaults/src/amount.rs now uses WeightChange::prepare and the packed
vault caller to propagate a failed address with its BaseStop, preventing
later lookups and snapshot writeback. Successful calls return the prepared
change. Both owner and children use the same indices, defaults and values.

Runtime logs: target.log gives ELF VA bytes in FDE 0x44ad9e0..0x44ae31f.
replay.py starts at the entry with delta in RDX, initial in RCX and the
three-pointer context in R9. It stops at 0x44add10 or an earlier failure.
0x44ae2c4 reports a total overflow before the signed delta test. The owner
key at +0x8c reaches 0x44a9430 via 0x44ada53. Mode dword 2 enables
child traversal. The leaf copy at 0x44adc4b..0x44adc5f supplies the same
callee at 0x44adc67. JO at 0x44adc72 leads to signed saturation and the
0x648b9c0 diagnostic. The join restores the saved totals. See sibling
amount-prepass for deeper traversal and vaults-amount-helper-115/shared-memory
for the connected conversion slots and bounds return buffer.

Test results: after.log gives 1280/1280 matching outputs per Cargo profile.
The evaluator records address paths as digits. 640 bypasses, 352 positive
joins and 288 stops include 96 failures on the owner and 192 on a child.
W and C mark total and child overflow. O, S, U and T are row, signed,
unsigned and settlement diagnostics. Three digits give final lazy readiness.
Both profiles compare ordered diagnostics, readiness, join or failing key
and stop type. The evaluator separately checks saved totals at the join.
Changing JLE to JL in evaluator memory altered 320 results. Comparing mode
against 3 altered 240. tests.log includes 21 vault tests per profile,
versions and input hashes.

## Reproduce

From repo root, default linker. Compile the probe against the initial
base debug rlib for before.log. Both profiles use the existing lockfile.

~~~bash
d=research/work-items/RE-001-node115-vault-weight-update/packed-prepass
a=(--locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
for opt in '' --release; do cargo build "${a[@]}" $opt; cargo test "${a[@]}" $opt; done
rustc --edition=2021 $d/probe.rs --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/p
PYTHONPATH=tools python3 -B "$d/replay.py"
p=research/work-items/vaults-amount-helper-115/shared-memory
PYTHONPATH=tools python3 -B "$p/replay.py" | diff "$p/after.log" -
for r in '44ad9e0 44add39' '44ae2a5 44ae2d4'; do set -- $r; objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node; done
~~~

Static only. Synthetic empty or single-leaf child trees, singleton indices,
absent third key and the same service hooks as shared-memory. No direct
comparison of Rust lookup paths without observable effects, private change
fields, post-join map writes, unwinding, concurrency or compiled identity.
No masks, placements or gates. Next compare snapshot and writeback after
the packed prepass with occupied and vacant target keys.
