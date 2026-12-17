# RE-007 #3916 · What does the question book write for o and so?

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 432bf79d6e7fe10a6a022f9ce7d14f1ed4486f55, checked again on
e536c4575892d4577e5e725200d238b9cbed7f6d. Static comparison only.

## Evidence

Two previously unregistered pretty JSON serialize_entry bodies use the same
u64 writer and the same B-tree iterator. All addresses are ELF VAs with
exclusive ends. Each window covers its exact .eh_frame FDE and one separate
post-ThinLTO Rust STT_FUNC. Both the compiled Question and the target select
two distinct instances in order. The four-field parent shares the second.

| Target | Caller and field | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x4666160..0x4666681 | 0x3c0c2b6 Question +0x38 o | 1218/1313 | 1217/1217 |
| 0x4644880..0x4644da1 | 0x3c0c2dc Question +0x50 so and 0x3c03ce1 four-field +0x38 o | 1220/1313 | 1217/1217 |

These are two physical extents and one normalized instruction shape. No caller
or helper credit. The key addresses 0x7b9b9a and 0x7ba255 and lengths 1 and 2
are read from the call setups in offline.log. Parent interpretation follows
RE-007-node115-risk-question-json. The rebuilt parents are used to tie symbols
to their fields only (504 and 469 B in this configuration versus 374 and 331 B).

Each entry calls 0x4713ba0 for the key, writes colon-space, prepares a
72-byte iterator from the 24-byte set, emits brackets (including the empty
case), and calls 0x37c4aa0 at three sites. The integer goes to 0x3d169d0
at +730. The +0x18 indent has checked increment/decrement. The reserve
helper is 0x43bd910. The target's memcpy import and three panic GOT slots,
unreachable message and three serde_json/src/ser.rs Locations are checked
by check.py. records.json gives all 24 four-byte PC32, PLT32 and GOTPCREL
fields per body, addend -4, symbols and resolved VAs. These are the only
masks. Both sets of readelf CFI rows agree after subtracting each FDE start.

## Interpretation and limits

Both fields serialize as ordered scalar sequences. A pair of u64s was a
stand-in for the second set in earlier parent comparisons. The inner loops
now support single u64 newtypes for both. Exact key names, type identities
and the reason the compiler kept two instances remain inferred. This model
uses two independently derived wrappers. The crate reuses the MIT parent
layouts and auxiliary callers from src/node115-risk-question-entry and its
vendored dependency versions. Extra callers retain separate serialize_key
and itoa functions. ThinLTO import limit 70 preserves the out-of-line iterator.
An exploratory one-set build with default import limit inlined it (1567 B),
limit 50 produced 1269 B. These are build choices, not recovered global flags.

Per-body result is relocation-qualified only. Binding checks do not establish
full helper bodies, source path identity, data placement, dynamic linking,
vtable or whole unwind/ELF equivalence. No component denominator or gate change.
Next compare the corresponding MessagePack collect_seq calls at 0x417c7e0
and 0x4175b60. No captured program was executed.

## Reproduce

Run at repository root with fresh work/set-a and work/set-b. Compiler and
tool versions, original bytes and comparison results are in offline.log.
bodies.bin contains only compiled object code. check.py reuses the MIT
ELF reader in RE-007-node115-risk-question-entry. Each build must match
both committed files including symbol and relocation metadata. Corrupting
the first opcode, iterator call displacement, panic string address or moving
the boundary one byte fails per extent. Rust tests exercise the inferred
empty, singleton, duplicate, sorted and unsigned endpoint cases independently.

```sh
p=research/work-items/RE-007-risk-question-sets
m=src/node115-risk-question-sets/Cargo.toml
for i in a b; do
  cargo +1.95.0 rustc --manifest-path "$m" --offline --locked --release --bin risk_question_sets --target-dir work/set-$i -j5 -- -C save-temps -Cllvm-args=-import-instr-limit=70
  python3 "$p/check.py" work/set-$i
done
cargo +1.95.0 test --manifest-path "$m" --offline --locked --release --target-dir work/set-a -j5
python3 "$p/register.py"
make catalogue
make verify test catalogue-check
```

To regenerate the compiled evidence use check.py work/set-a --write before
the second comparison. The two generic serde_core SerializeMap instances
are registered through tools/vaults_registry_i3925.py in the vendored
dependency shard, with risk as research allocation only.
