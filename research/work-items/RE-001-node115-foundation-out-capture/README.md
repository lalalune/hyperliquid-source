# RE-001 #3906 | How does out_recver release its remaining capture?

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 7e579f4337d4c8de91003d1e45e30d9a578f35cd with the sibling
dual-observers and subscriber-drops models. One rust-core dependency
comparison. No gate claim or captured execution.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, pyelftools 0.33
and the vendored build prerequisites, run

```sh
d=research/work-items/RE-001-node115-foundation-out-capture
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/check.py" >work/out-capture.log
cmp "$d/offline.log" work/out-capture.log
objdump -d -Mintel --start-address=0x5a4e800 --stop-address=0x5a4ea96 artifacts/node/115/hl-node
objdump -s --start-address=0x457d20 --stop-address=0x457d40 artifacts/node/115/hl-node
make verify catalogue-check
```

Initial registration uses `python3 "$d/check.py" --register` followed by
`make catalogue`. [build.sh](build.sh) gives all options. The two builds
share locked offline Cargo dependencies and each recompiles the Rust
inputs, including the RE-008 batch-17 message model, lock registration,
Tokio sender, and [dual-observers](../RE-001-node115-foundation-dual-observers/)
layouts. They link with ThinLTO, 16 main codegen units, cold threshold 75
and force-import-all. Rustc exited zero but LLVM printed 635 failed
external import diagnostics per build. See [offline.log](offline.log)
for samples and work/re001-out-capture/{first,repeat}/diagnostics.log
after replay for full output. Without the import option the function
measured 667 bytes. No probe executable was run.

## Evidence

The .text FDE at 0x13a6f50 covers [0x5a4e800, 0x5a4ea96) in ELF VAs.
Four direct calls at 0x5a5cd36, 0x5a5cd4c, 0x5a5cd80 and 0x5a5cd9d
resolve the Tail edge in [launch-drops](../RE-001-node115-foundation-launch-drops/).
The other opaque drop there is covered by [out-receiver](../RE-001-node115-foundation-out-receiver/).

The first 75 bytes write two zeroed 16-byte halves to +0xd8 then +0xc8,
then replace them from 0x457d30 and 0x457d20. The resulting 32 bytes
start with 1 followed by 31 zeroes. The model uses a volatile aggregate
store, a compiler fence and an ordinary assignment. The stores establish
neither the original Rust primitive nor the purpose of the buffer.

The subsequent release order is independent of field offset. The pointer at
+0xc0 uses 0x5a8ca60, +0xa0 uses 0x5a8ddb0 and +0xa8 uses 0x5a8c110.
The +0x60 pair calls 0x5a56e20 before +0xb0 releases through 0x5a8c530.
Then +0 and +8 use 0x5a8e800 and 0x5a8e320. The +0x28 group calls
0x5a4e6a0 before the +0x10 tree loop through 0x51dc470. The +0x88 group
calls 0x5a56f00 before the final +0xb8 tail release through 0x5a8f2e0.
Cleanup can instead call 0x5a4dd90 for the pair and 0x5242510 for the tree.

## Comparison and limits

[main.rs](main.rs) models this prefix with one scoped guard per field.
The guards implement the inferred release order during normal return and
unwind. The original source structure and total enclosing type size are
unknown. [shared.rs](shared.rs) instantiates seven Arc payloads in a
separate crate. The compile-time offsets describe the layout witness.

[body.bin](body.bin) preserves the linked bytes. Both builds reproduce
the function, its relocations, exact CFI and LSDA (target 0x3e6a2c).
577/662 bytes match raw, 558/558 outside 26 four-byte PC32, PLT32 and
GOTPCREL fields. One relocation-qualified window, zero raw-identical or
unmatched. [windows.json](windows.json) records every field and binding.
Replay checks both data addresses and contents, direct and GOT bindings,
RELATIVE addends and the unwind PLT. It rejects truncation, extension
and all 662 code and 32 data low-bit flips.

The first exploratory model with a plain hash tail matched text outside
fields but missed the LSDA. The lock-bearing hash and other recovered
payloads in this build match both. The helper checks remain diagnostic.
Four Arc finalizers and the counted sender and three-Arc group differ
in length. The tree iterator differs even at equal length. The equal
103-byte pair and 199-byte group still need transitive operand checks.
No extra helper credit. Vtables, CIE/personality, original crate graph,
other data, whole-ELF placement and behavior remain open. Next resolve
the last-reference slot 0x64e6f10 inside 0x5a56f00.
