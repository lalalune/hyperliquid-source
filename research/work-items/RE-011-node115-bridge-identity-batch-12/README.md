# RE-011 · #3917 · Bridge2 finished withdrawal field

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `11ce31103`. Can the same outlined field logic as the
[tracker fields](../RE-011-node115-bridge-identity-batch-10/) reproduce
the iterator setup for finished_withdrawal_to_time?

## Observations

The state serializers at 0x291e600, 0x44d2370 and 0x5afb950 pass owner
+0x1a0 to 298-byte FDEs at 0x293ece0, 0x44f7d10 and 0x5b684f0.
The mode byte at writer +11 controls the 27-byte key. On a key result
other than 2 the field writes the high-bit tag and both returned words,
bypassing iterator setup. Otherwise the first storage word selects a
branch. For 0x8000000000000000 the word at +8 distinguishes zero from
nonzero. On the other path +24 is tested for zero and the code computes
two spans using +16 and the first word, with 48-byte elements. Both
paths populate a 72-byte stack argument to the last call.

## Reconstruction and limits

[probe.rs](probe.rs) instantiates the bridge crate's TrackerField with
a VecDeque or BTreeMap iterator wrapped in Pairs. The opaque 12-byte
payload with BridgeRequestKey models the observed stride. This FDE
does not identify the payload fields, prove the original Rust types or
establish iteration order inside the downstream writer. The external
callbacks are boundaries. This does not replace the state model.

[verify.py](verify.py) clears the three complete FDEs in its search
copy. It finds the key immediately after the withdrawal_finalized_votes
literal in each parent's pool and the string writer via parent +0x89.
The pair writer is the unique 1445 or 1629 byte FDE sharing the +0x64
array writer and calling children of lengths 553, 298 and 298 at the
recorded call positions in the verifier. These discriminators were
derived on #115. [Records](records.json) retain each parent, call site,
child destinations and bindings. The addresses suffice for placement.
The callees, original link layout and whole parent functions remain open.

## Offline evidence

Rust 1.95.0, opt-level 3, checked overflow, one codegen unit. Python
3.12.3 and GNU objdump 2.42. One compiled symbol with three RELA fields
at offsets 33, 55 and 282 matches 286 unmasked bytes in each copy.
Applying signed S + A − P to the object gives 894/894 equal bytes with
zero masks. All nine single-destination shifts and 21 instruction
mutations fail their comparisons. These are shared serializer windows.
No first-party closure or gate change. No probe or node execution.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-12
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x44f7d10 --stop-address=0x44f7e3a artifacts/node/115/hl-node
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make reproduce
make catalogue
make verify test catalogue-check
```
