# RE-010 #3925 vaults — convert selected rows inside the amount calculation

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2a3f19fee12b15fa39baadad4843692916043c86. Independent Rust
in src/vaults/src/amount.rs with existing Cargo.lock.

## Evidence

Change types: non-ui
Test results: 324 joined cases passed, 18 tests each debug and release, both dependent crate checks and make verify catalogue-check passed.
Proof of change: before.log shows the missing row-level API at compile time. The old helper required a converted scalar. after.log compares the new path to both static evaluators and detects a changed result displacement.
Runtime logs: target.log records ELF VAs, raw caller bytes, versions and base hashes. suite.log records offline checks and changed source hash. No captured executable ran.

At 0x44a9472..0x44a9480 the FDE starting at 0x44a9430 selects
the non-null map result or 0x64fda80. At 0x44a949d edx and ecx
are both 1, r9 points at context +0x148 and rdi at rsp+0x20.
The slot 0x64e6d20 resolves to 0x3beb980. See also
../../vaults-base-conversion-115/slot-callers.tsv and its operand-widths
packet for the inner 0x448b800 call. Mode 1 includes tagged rows here
because the separate inclusion flag is set. Only word zero is consumed
at 0x44a94a3. Rust returns the other words and event counts for inspection.

The replay replaces the scalar base stub's output with four actual static
loop results using the caller's flags and cell selection. Separate simulated
memories are joined by logical fixtures, not shared native pointers.
The grid crosses two lookup paths, three starts, six ordered row lists,
three held amounts and three bonus states. It compares all words, signed
and unsigned overflow counts, final signed value and ordered outer events.
The last case changes when the evaluator reads rsp+0x28. A zero divisor in
a selected versus unused cell tests stop propagation separately in Rust.

## Reproduce

From root with this packet on base (missing API) and change run

```bash
p=research/work-items/vaults-amount-helper-115/converted-cell
args=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
cargo build "${args[@]}"
python3 -u "$p/replay.py"
cargo test "${args[@]}"
cargo test --release "${args[@]}"
for m in exchange action-dispatch; do cargo check --offline --locked --manifest-path src/$m/Cargo.toml --target-dir work/vdeps; done
make verify catalogue-check
b=artifacts/node/115/hl-node
readelf -wf "$b" | grep -E 'pc=000000000(44a9430|3beb980|448b800)'
readelf -Wr "$b" | grep -E ' (3beb980|448b800)$'
objdump -Mintel -d --start-address=0x44a9430 --stop-address=0x44a94ad "$b"
```

## Limits

Cell and amount names are inferred. Rust takes logical ordered rows and
resolved held and bonus inputs. Map probes, lazy initialization, actual
default contents, third-store access and diagnostic helpers remain open.
Action dispatch still supplies precomputed inputs. No compiled comparison,
mask, registration or gate requested. Next reconstruct the second store's
key-zero lookup and feed its result to this call.
