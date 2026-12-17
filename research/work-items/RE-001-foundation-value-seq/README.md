# RE-001 #3906 · ValueState over a byte sequence

Foundation, Linux x86-64 hl-node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 450df4700d. Static comparison of the five 688-byte
ValueState visitors in the [foundation inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv).
Can one locked Rust build explain the two cleanup layouts with five distinct
pairs of field visitors?

## Evidence

ELF VAs. Subtract 0x1000 for .text file offsets. Each end is exclusive.
The call column is an E8 instruction inside the indicated caller FDE.
The final columns show direct visit_u8 destinations for the two fields.

| Reader | End | Caller | Call | vks | hvs |
|---|---|---|---|---|---|
| 0x1874830 | 0x1874ae0 | 0x1c1d0b0 | 0x1c1d9fa | 0x2724670 | 0x27277f0 |
| 0x1874ae0 | 0x1874d90 | 0x1914770 | 0x191510b | 0x2727270 | 0x2726bf0 |
| 0x1874fd0 | 0x1875280 | 0x1ab4fb0 | 0x1ab58fa | 0x2727270 | 0x2727d70 |
| 0x1875280 | 0x1875530 | 0x198fa70 | 0x19903c7 | 0x2727270 | 0x27281f0 |
| 0x1875770 | 0x1875a20 | 0x195d870 | 0x195e233 | 0x2724670 | 0x2724470 |

Each takes bytes from a cursor/end pair, checks the consumed count for
overflow before each read, and calls the two field visitors in order.
Missing elements use 0x17fbb40 with lengths 0 and 1. Both paths reference
0x641f830, a 33-byte string slice pointing to "struct ValueState with 2 elements"
at 0x5ccdce. The expected-type vtable at 0x641ce90 has size 16, alignment
8 and a method at 0x5c4f180. The corresponding object relocation names
Expected::fmt. The overflow Location at 0x642e2b8 has line 1096, column 17,
matching the source serde_core/src/de/value.rs site. File paths differ.
These five readers are Serde copied-byte SeqDeserializer paths. Two of
the enclosing MessagePack decoders are measured separately below.

The first and last readers multiply capacity by 104 and call 0x24444f0
while draining the tree. The middle three shift by five and call 0x244be40.
Their unwind drops are 0x187e9f0 and 0x1879490 respectively. The allocator
slot 0x64df4a0 resolves to 0x635de30. Each reader has 17 four-byte fields
from .rela.text, with addend -4. The comparator checks every destination,
the RELATIVE slots and the _Unwind_Resume PLT binding. See [census.json](census.json)
for symbols, hashes, FDE and LSDA offsets, differences and masks.

## Implementation and comparison

[stage.py](stage.py) adds two ValueState contexts and four consuming tree walks
to a scratch copy of the [RE-008 harness](../RE-008-alt-vote-trackers/harness/).
It leaves the Rust types, serde derives, L1Map implementation, dependencies,
allocator, lockfile and release profile unchanged. Without these additions
the original harness produced 559 bytes for Validator/NoVoter/Signature,
562 for Validator/NoVoter/unit and Validator/CValidator/unit, and lacked
the other two specializations. With the walks, tree cleanup inlines up
to dying_next. Five separately emitted symbols match. The same compiled
first-field visitor always maps to the same address. Each second-field
visitor maps to its own address.

| Start | Modeled hvs key | Modeled value | First and second row sizes |
|---|---|---|---|
| 0x1874830 | CValidator | Signature | 104, 96 |
| 0x1874ae0 | NoVoter | () | 32, 0 |
| 0x1874fd0 | Address | () | 32, 20 |
| 0x1875280 | CValidator | () | 32, 20 |
| 0x1875770 | NoVoter | Signature | 104, 72 |

The model uses a 32-byte Validator for vks throughout. These names are
inferences. For example, the two 20-byte keys cannot be distinguished by
stride. The second visitor of 0x1875280 is also called for both fields at
0x1874d90, consistent with the two CValidator fields of the action tracker.
The caller cleanup helpers 0x188d680, 0x1886970, 0x18872f0, 0x1888ac0 and
0x188c0f0 in table order support the row sizes. The second deque deallocation
is absent at 0x1886970. That alone cannot identify an uninhabited key type.

## Prior coverage

While this packet was pending, e277452a6d registered all five 688-byte
functions in [the ValueState shard](../../byte-windows/foundation-value-state-visit-seq.json).
All five compiled body SHA-256 values agree. They remain here as
independent witnesses for the outer calls and distinct field assignments.
The drops at 0x1886970 and 0x188c0f0 also agree with the compiled bodies
registered by f50c808493 and e73b69167d respectively. They remain witnesses.
The other two drops and two outer decoders contribute 11,466 bytes, with
10,831 raw and all 10,802 outside 166 relocation fields equal. The
eleven-function replay totals below include the seven earlier registrations once.

## Cleanup comparisons

The same two builds emit the following four drop functions. They are
allocated to foundation as rust-core dependencies. The first three share
the outer callers of the corresponding readers, independently checking
the proposed map combinations. All three use CGU 00. The pair uses CGU 14.

| Drop FDE, exclusive end | Call | Model | Raw | Outside fields |
|---|---|---|---|---|
| 0x1886970..0x1886a6f | 0x1915756 | Validator, NoVoter, () | 234/255 | 231/231 |
| 0x1888ac0..0x1888bd4 | 0x1990a5d | Validator, CValidator, () | 250/276 | 248/248 |
| 0x188c0f0..0x188c204 | 0x195e874 | Validator, NoVoter, Signature | 250/276 | 248/248 |
| 0x2304d10..0x2304e1a | 0x2305b8d | UserUsd and ValueState of Validator, CValidator, () | 240/266 | 238/238 |

The 96-byte pair walk at 0x2305b60 also calls 0x2304d10 on unwind at
0x2305bed. The pair destructor reads capacity at +32, drains the first
tree through 0x244be40 and hands the second tree to 0x24726c0. The latter
two destinations agree with 0x1888ac0. Its exceptional second map drop at
0x22faa40 differs from 0x187ab20 in 0x1888ac0. This links a second layout
to the same helper pair without claiming that a 32-byte prefix proves
UserUsd. No other copies are registered here. In particular the calls
in the earlier RMP Result drop and FDE twins packets are references to
these addresses, not comparisons of these bodies.

## Outer MessagePack decoders

Two more complete FDEs come from rmp-serde 1.3.0 any_inner instantiated
over the derived ValueState visitors. Both carry the vendored-crates
dependency tag under foundation, following RE-008-alt-vote-trackers.
A trial with just the first two walks reproduced all nine functions above
but the outer decoders had lengths 5,526 and 5,534 respectively. The
additional walks consume the second trees by value. The inlining change
also reproduces both outer functions in the same build.

| FDE | Caller | Call | Raw | Outside fields |
|---|---|---|---|---|
| 0x1ab4fb0..0x1ab6508 | 0x19448b0 | 0x1944e3f | 5,172/5,464 | 5,160/5,160 |
| 0x1c1d0b0..0x1c1e604 | 0x18f0390 | 0x18f0768 | 5,169/5,460 | 5,156/5,156 |

Each passes through the same field decoder 0x18ac2f0. In both, the
three-byte strings at 0x5cbb8c and 0x5cbb8f match the compiled vks and hvs
keys. The repeated Rows calls bind to 0x1a2d660 and 0x18c7950 for the unit
model and 0x1b7fe50 and 0x193d050 for signatures. The sequence visitor call
at +0x94a in each outer function references the exact compiled symbol of
its 688-byte reader. The respective drop sites reference 0x18872f0 and
0x188d680, already registered elsewhere.

Each outer function has 76 four-byte relocations. The field at +0xef has
addend 896 and addresses the second table 900 bytes after the first.
All other fields have addend -4. At bases 0x550978 and 0x5b9450, the
comparator separately checks all 225 and 18 table entries against the
compiler's section relocations, with every arm inside the same FDE.
One changed bit in each of the 486 entries fails. The 1,944 data bytes
are excluded from function totals. Non-table destinations are pinned
from disassembly and checked across shared symbols. Destination agreement
alone does not identify the original helpers.

## Reproduce

From repository root, Linux x86-64 with the locked dependencies cached,
rustc 1.95.0, Python 3.12 and pyelftools 0.33. Only offline compilation
and static analysis. Neither captured code nor harness binaries run.

```sh
d=research/work-items/RE-001-foundation-value-seq
python3 "$d/stage.py" work/outermodel8
for dir in work/t8c work/t8d; do
  (export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/$dir" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
   cd work/outermodel8
   cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu)
done
python3 -B "$d/census.py" work/outermodel8 work/t8c work/t8d
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1874830 --stop-address=0x1875a20 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2304d10 --stop-address=0x2305c20 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1886970 --stop-address=0x188d7f0 artifacts/node/115/hl-node
```

For the baseline use the original harness directory in place of work/outermodel8.
Both final builds used fresh target directories. Append `--write` to the census command to
regenerate the compact evidence. Run `python3 -B "$d/register.py"` then
`make catalogue` for registration.

## Results and limitations

[Offline log](offline.log). Both builds agree on 11 distinct symbols,
relocations, CFI instruction streams and LSDAs (48 bytes for the inner
readers, 36 for drops, 168 for the outer decoders). Zero raw-equal bodies,
11 relocation-qualified, zero unmatched of these 11. In total 14,440/15,437
raw bytes match and 14,381/14,381 outside 264 fields. All 123,496 single-bit
mutations, one-byte shifts, alternate hvs destinations and length changes
by one fail the combined byte and destination check. No credit here for
0x1874d90, 0x1875530 or any unlisted helper.

No claim of original type names, helper body identity, full vtable, CIE,
personality, link placement, component denominator or whole-ELF identity.
No gate change. Next test the two 20-byte key assignments against the
tuple readers below 0x18c7950 and 0x1af3350.
