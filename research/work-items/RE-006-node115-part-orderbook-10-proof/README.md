# RE-006 #3915 · Orderbook 10 · Unlink placement on #115

Linux x86-64, ELF virtual addresses. Target `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source, catalogue and reference packets at `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Question for the coordinator: can the existing registered
`node115-re006-obws-58dfbc0` and `node115-re006-obws-58dff20` be compared
including all relocation fields? Both are candidates for placed comparison.
No additional owned bytes. Only this packet changes.

## Scope and observations

`src/node115-order-unlink-level/lib.rs` is the sole unit. It includes
`../node115-book-order-unlink/lib.rs` by path and uses alloc's BTreeMap.
Its resume consumes SideCall, removes the two-lane key and updates totals
even on a miss. Its logical representation does not encode slab adjacency,
event layout or cleanup. The existing RE-006-node115-orderbook-ws-thinlto
harness provides a separate compilable Rust owner in l1/src/unlink.rs.
The byte comparison below is for that rebuild. The 12 unit tests exercise
the assigned crate and included prefix, including a miss, saturation and
the retained-length 31/32 boundary.

The verifier checks the indexed .eh_frame entries against their CIE and
PC-relative start/range fields. Four wrapper calls at 58e1a8c, 58e25cc,
58e3174 and 58e3db4 split two per owner. Each has 24 direct branches
landing on decoded instructions. At +1cf the byte test gates a call at
+1fb with level+50 and a stack key. The zero arm joins its fallthrough
at +200, where the quantity and count updates use sub/cmovae and cmp/adc.
See offline.log for the two disassemblies, fresh object hex, ELF relocation
names, addends, predicted bytes and peer xrefs.

| Owner | Raw object | Outside fields | Independently predicted fields | Combined |
|---|---:|---:|---:|---:|
| 58dfbc0 | 804/860 | 788/788 | 72/72 | 860/860 |
| 58dff20 | 804/860 | 788/788 | 72/72 | 860/860 |

Each has 18 four-byte fields, including 16 bytes already equal by chance.
All 112 raw differences across both are accounted for. No final masks.
For each field the verifier compares little-endian S + A - P separately
against the image, using A = -4 and P = owner VA + relocation offset.
S means the slot for GOTPCREL, the direct or PLT destination for PLT32
and the object address for PC32. No code is patched.

## Placement evidence and inferences

* Match the registered symbols and raw body hashes in fresh ThinLTO objects.
  For non-data references shared with unlink, join on relocation kind and
  actual symbol to the disjoint link bodies 58df790 and 58df360 and rest
  body 5911b30. Repeated witnesses must agree. This predicts the reversed
  event pairings, including grow slots resolving to 5962310 and 59630a0
  and event drops 5948db0 and 5947550 respectively. Only shared symbols
  are used. Peer-only relocations need not have consistent destinations.
  The two registered rest addresses reuse one compiled symbol, so only
  one is used. The log records dynamic slot bindings.
* The independent RE-001-node115-foundation-map-demotion remove record
  gives 4de02d0 for the PriorityMap call. Its original object checks at
  594/613 raw with all 589 non-field bytes equal. This association uses
  the established priority removal semantics and the separate map rebuild.
* Infer the two neighbor unwrap roles by Rust source position (39/43).
  Anchor the target Location sequence on link's +3b4 and +3c1 references
  to book_orders.rs 81/89. Validate all three subsequent records by their
  RELATIVE file strings, lengths, lines and columns. They identify impl_sz.rs
  9:1 and book_orders.rs 137:44 and 145:44. The remaining unwrap uses
  rest's three LEAs, validated by the exact message, level.rs 32:54,
  zero-size vtable header and TryFromIntError formatter string. These are
  role correspondences. Rebuilt source paths and line numbers differ.
* Only after prediction, corrupt each actual operand independently by one
  bit in a scratch copy. Require exactly the affected field to fail.
  Also substitute the other event class's grow and drop predictions.
  All 36 corruptions and four substitutions fail as intended.

## Offline replay and checks

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, Cargo and rustc 1.95.0.
From repository root with the FDE index and locked inputs cached.
The initial offline build lacked hashbrown 0.14.5. A locked build fetched
missing public inputs, then offline rebuild and replay passed. The verifier
runs Cargo with two jobs, release, ThinLTO per harness profile, save-temps,
x86_64-unknown-linux-gnu and work/p10build as target directory.

```sh
set -eo pipefail
p=research/work-items/RE-006-node115-part-orderbook-10-proof
make doctor >work/p10doctor 2>&1
make verify >work/p10verify 2>&1
python3 "$p/verify.py" >work/p10replay
cmp "$p/offline.log" work/p10replay
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-order-unlink-level/Cargo.toml --target-dir work/p10tests -- --test-threads=1 | grep -E '^test .* \.\.\. ok$|^test result:' >work/p10results
cmp "$p/tests.log" work/p10results
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits

Placement is conditional on the documented peer and source-role mappings.
The registered harness includes external stand-ins such as bug_log.
No identity of helper internals, panic payloads, LSDA, whole ELF or native
tree storage follows. No captured execution or gate changes. A further check
would compare the two LSDA call-site tables to the compiled cleanup regions.
