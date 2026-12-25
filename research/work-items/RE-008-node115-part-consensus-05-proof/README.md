# RE-008 #3926 · Second collector dispatch around adjacent compaction

Non-UI, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source snapshot tested at `9651225dfb6366c13db798484589427be20bbe44` plus
the new units hashed in [offline.log](offline.log). MIT, independent Rust.

## What changed

The dependency-free no_std library covers adjacent runs only. Its
input_only_driver.rs is a std hex adapter. The adversarial tests and sealed
3,373-row test exercise the leaf, with no caller scratch policy. The existing
[leaf study](../RE-001-adjacent-last-115/README.md) and
[tree cursor study](../RE-017-abci-tree-cursor-115/README.md) stop at the
indirect large-sort boundary. The [publication study](../RE-012-node115-gossip-validator-publication/README.md)
identifies the subsequent map builders. This extends the indirect edge and
separates its input count from the retained count using real compact().
An initial lib.rs addition broke the old packet's source digest in make verify.
Restored that file exactly. New src/node115-adjacent-last/caller.rs is a
companion module compiled by tests/caller.rs and probe.rs, outside the
sealed library exports. No new Cargo dependencies.

## Observations and interpretation

- In FDE 0x4dfe6d0 the count at rsp+210h selects bypass below 2, insertion
  at 2..20 and call 0x4dff860 via RELATIVE slot 0x64e8050 above 20.
  Both sorter returns rejoin at 0x4dff152. RDI points to rsp+200h for
  the call at 0x4dff15a to 0x5b2d510. Its +10h count is reloaded at
  0x4dff16f. JBE at 0x4dff17b includes 64 in the 0x58046d0 arm.
  Larger counts take the 0x5160b30 arm. Ring and tree are inferred names.
- Slot destination 0x4f36650 reserves 4096 stack bytes. SHR/SUB forms
  ceil(n/2). CMOVB then CMOVBE select max(min(n,250000),ceil(n/2)).
  Below 129 scratch rows the 0x4f643e0 call receives RSP and capacity
  128. R8 is one through 64 input rows. Otherwise the flag is zero.
  Above 128 scratch rows the request is 32 times the selected count.
  This stays at 8,000,000 bytes from 250000 through 500000, inclusive.
  The two size guards reduce to checked multiplication and an isize
  bound for multiples of 32. Extreme counts are arithmetic probes only.
- On a null allocation, 0x4f36730 passes (4,bytes) to 0x141e264.
  Size rejection passes zero in RDI at 0x4f366c0. Successful heap
  traces release the same pointer and size with EDX zero after sorting.
  Allocator roles are inferred from argument flow and the linked slots.
  Rust returns the plan only. It never allocates scratch or performs a sort.

## Offline replay from repository root

```sh
p=research/work-items/RE-008-node115-part-consensus-05-proof
d=src/node115-adjacent-last
make doctor
make verify
rustfmt +1.95.0 --edition 2021 --check "$p/probe.rs" "$d/tests/caller.rs"
cargo +1.95.0 test --offline --locked -j2 --target-dir work/c05/target --manifest-path "$d/Cargo.toml"
python3 -B "$p/verify.py" > work/c05-replay.log
cmp "$p/offline.log" work/c05-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The log gives raw VA bytes, disassembly, FDE hashes, relative slots,
boundary outputs and rejected mutations. No masks. The verifier reads
actual pcrel FDE starts and ranges, checks direct jump boundaries and
evaluates the selected integer instructions with synthetic helper returns.
66 instructions (230 of 276 wrapper bytes) visited. The remaining landing
path and unwind behavior are open. Three null paths stop at the error call.
144 Rust plans match. For counts 0..129 the two fixture columns give
builder, retained count and first payload for distinct and initial-repeat
inputs. An independent run-end oracle supplies the lengths and payloads
for the decoded caller branch. The sealed test separately checks all
old-length bytes. Three in-memory instruction mutations change the builder,
flag and large-count result. Seven Cargo integration tests passed.

No captured execution, dynamic symbol resolution, full caller emulation,
large-sort tie-order proof, map construction, protocol validity or new
compiler identity claim. Existing catalogue credit includes the 312-byte
leaf and 276-byte wrapper. No additional byte registration or gate requested.
