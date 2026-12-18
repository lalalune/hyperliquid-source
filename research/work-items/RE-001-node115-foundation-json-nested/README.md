# RE-001 #3906 · Distinguishing validator and vote maps

**Comparison only, zero additional registry entries.** Main
0f2f8fb429 registered the remaining visitors while this work was
in progress. The [L1Map packet](../RE-001-node115-foundation-l1-map-serde-visitors/)
lists layout alternatives. This packet tests the assignments against
specific caller and helper edges. Do not register these windows.

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree d70acd3bbd. Can separate Rust instantiations explain the
two 664-byte address-map readers with fingerprint d89f22d43700600c
in the [foundation inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)?
Which field readers and cleanup functions distinguish them?
The shape candidates come from
[RE-008](../RE-008-alt-global-votes/harness/l/src/lib.rs), particularly
AddressVotes, UniqueKeyState and ValueState. The probe instantiates
the [Wave 3 SmallMap](../RE-001-node115-foundation-small-map-json-wave3/small_map/)
and uses the address decoder model from the address rows packet.

The separate comparison for 0x375cb50 covers one visitor (615 B, 553 raw-equal,
547/547 outside 17 relocations). Main a1ce497609 already registered
0x3739460 and 0x373bfb0. Their distinct field and cleanup paths are
the controls for attributing the inner vote map. Their compiled bytes
and comparisons remain in `prior_controls` in census.json.

## Observations

All coordinates are ELF virtual addresses. Ends are exclusive.

| Visitor | End | FDE | LSDA | Caller FDE | Direct call |
|---|---|---|---|---|---|
| 0x3739460 | 0x37396f8 | 0x1204468 | 0x2c37a8 | 0x3c7a330 | 0x3c7a562 |
| 0x373bfb0 | 0x373c248 | 0x1204900 | 0x2c39d0 | 0x3c7fe70 | 0x3c800a2 |
| 0x375cb50 | 0x375cdb7 | 0x1207fd8 | 0x2c51f0 | 0x3c6fc90 | 0x3c6fec2 |

All three visitors allocate 64-byte rows with alignment 8 through 0x43bbb80
and have duplicate-key errors referencing 0x79dce8. The first visitor
calls 0x421a240 for the key, 0x3f494c0 for the value and 0x3cb3560
for construction. The value reader calls 0x40a4af0. Its +0x6f9 and
+0x810 loads reference `delegator_to_epoch_delegation` at 0x7c38a0 and
`total_delegated` at 0x7c3891. Both +0x3b7 and +0x598 call 0x3c8ac30,
which calls the [address triple](../RE-001-node115-foundation-json-address-rows/)
at 0x373b9c0. That nested body earns no further credit here.

The outer vote visitor
calls 0x421a240 for the key, 0x3f4a300 for the value and 0x3cbe8d0 for
construction. The value path calls 0x4101a40. Its field error sites load
`qst` and `vts` at 0x7c4ea0 and 0x7c4ea3. Calls at +0x291 and +0x568
both reach 0x3c6fc90. The latter calls the inner visitor at +0x232.

The inner key and value readers are 0x3f47e00 and 0x3f49280. Its
builder is 0x3cbeab0. The value path calls 0x40b2660, with references
to `vks` and `hvs` at 0x7c4cc6 and 0x7c4cc9. Its +0x2b4 call goes
through 0x3ca7450 to 0x3755170. The field instructions and caller
checks are in replay.py. The observed path is bounded to these edges.

## Implementation and comparison

The validator model pairs a u64 total with an address map of three
u64 fields. A build without the three IntoIter references in main.rs
emitted a 778-byte visitor with inline element cleanup. Keeping the
iterator methods and destructor reachable reproduces the out-of-line
vector drop call, with the correct pair and vector cleanup bodies.
The pair cleanup is selected from the same codegen unit as the
visitor. Other imports can differ. The hypothesis about the nested
layout does not establish the field aliases or the epoch convention.

The outer vote representative has a 20-byte address key and a quorum state
with a unit-keyed map. The inner value contains two maps, one with
address keys and one with an uninhabited key. We model their values
with chrono NaiveDateTime. The concrete types and wire contract remain
inferences. Unit-key growth needs a separate library user to emit the
indirect growth call. An earlier probe without that use gave a direct
call and disagreed with 0x375cb50.

Two clean builds reproduce 3 relocation-qualified windows, 0 raw-equal,
1,765/1,943 bytes raw-equal and 1,747/1,747 outside 49 four-byte PC32,
PLT32 and GOTPCREL fields. See census.json for each offset, addend,
symbol, destination and differing byte, bodies.bin for unmodified
compiler bodies, and offline.log for VA, length, raw and unmasked
equality counts. The replay compares the compiler exception tables and
the unwind records, excluding the CIE personality pointer, FDE CIE
pointer, initial location and LSDA pointer. All reference CIE 0x103d604
and personality slot 0x64efa28.

Nine more full bodies compare outside their relocation fields without
registration. All three next_value_seed helpers match, as do
the validator pair and vector cleanup at 0x36cf1e0 and 0x36d0d80,
the outer vote pair
drop at 0x36d6460, Vec drop glue at 0x36d7fa0, Vec::drop at 0x3da32e0
and inner Vec drop glue at 0x36d5140. The replay checks the corresponding
caller relocation symbols and the helper destinations. This evidence
does not extend to every downstream drop or error path.

## Negative controls and limits

An opcode mutation fails comparison. A changed growth displacement
passes masked comparison and fails binding verification. Swapping 0x3739460 and
0x373bfb0 passes the masked comparison and fails the destination check
in both directions. Their distinct visitor symbols have identical
unrelocated bytes. Their value, builder, vector drop and cleanup
symbols differ and the corresponding target calls reach different
functions. Each visitor has its own compiled instance. No additional
615-byte lookalikes are counted. A truncated comparison is rejected.
The uninhabited-key probe at 0x3755170 has equal extent (253 B) but
differs at +35 and +36 in the first tag test. It is excluded.
Next isolate that branch and the nested tree traversal at 0x3904b80.
The validator vector destructor at 0x3da48c0 remains unmatched.
Key parsing, full field decoders, builders, vtables, personality
identity and final link placement remain open. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO,
16 CGUs, Python 3.12, capstone, pyelftools and GNU c++filt. From the
repository root with two fresh build directories, static analysis only.

```sh
p=research/work-items/RE-001-node115-foundation-json-nested
bash "$p/build.sh" work/nested-1
bash "$p/build.sh" work/nested-2
python3 -B "$p/replay.py" work/nested-1 work/nested-2
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration add `--write` to replay and then run

```sh
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```
