# RE-010 #3925 vaults — base conversion operand widths

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 69b900af4ee7baf89b1ca9eebf36d65f99265f65. Independent Rust change
in src/vaults/src/amount.rs. Base hashes and versions in target.log.

## Evidence

Change types: non-ui
Test results: 17 tests per profile, both callers checked, verify and catalogue-check passed. Offline exchange dependency miss resolved via locked crates.io fetch.
Proof of change: before.log records 196 mismatches in 500 comparisons. after.log records zero on identical inputs. Cap 256 previously admitted a quotient where mode 4 divides by zero.
Runtime logs: suite.log includes changed source digest and a static comparison-immediate corruption control. No node execution.

ELF VAs in target.log and parent slot-callers.tsv identify the loop FDE
0x3beb980..0x3bebd62, skip dword at 0x3bebb18 and call at 0x3bebbaf
via RELATIVE 0x64e95d8 to 0x448b800..0x448b967. The entry compares
the entire tag to one and loads the adjacent dword at +4. Mode 4
zero-extends r8b. Rust widens the public tag to u32 and retains wide
divisor and cap inputs, narrowing at use. High divisor bits are synthetic
controls outside the stored dword. High cap bits also perturb the unused
upper flag and mode bytes. Tag roles are inferred. The static evaluator
checks four words or a division fault for one-row deques in modes 1 and 4.
No claim about live tag validity, scaled modes, ABI identity, masks,
compiled windows or gates. Next connect mode 1 to the amount helper.

## Reproduce

Run at repository root with this packet on base and change. Base replay exits 1.

```bash
p=research/work-items/vaults-base-conversion-115/operand-widths
args=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
cargo build "${args[@]}"
python3 -u "$p/replay.py"
python3 "$p/control.py"
cargo test --release "${args[@]}"
cargo test "${args[@]}"
for m in exchange action-dispatch; do cargo check --locked --manifest-path src/$m/Cargo.toml --target-dir work/vdeps; done
make verify catalogue-check
b=artifacts/node/115/hl-node
readelf -wf "$b" | grep -E 'pc=000000000(3beb980|448b800)'
readelf -Wr "$b" | grep -E ' (3beb980|448b800)$'
objdump -Mintel -d --start-address=0x3bebb13 --stop-address=0x3bebbb5 "$b"
objdump -Mintel -d --start-address=0x448b800 --stop-address=0x448b967 "$b"
```
