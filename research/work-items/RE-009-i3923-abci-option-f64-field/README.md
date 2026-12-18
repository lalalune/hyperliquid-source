# RE-009 #3923 · Optional binary64 in the ABCI checkpoint

Component abci, Linux x86-64 node #115, ELF virtual addresses,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree at 385e3aa69b. Static analysis only. Does the checkpoint
share an optional binary64 encoder between two different key lengths?

## Evidence

The [state writer](../RE-009-node115-abci-state-writer-copies/) at
0x422ed40 calls 0x3c13960 at 0x422ee82. The two paths below both reach
the complete 316-byte .text FDE [0x3d34dd0,0x3d34f0c).

* At 0x3c1511d and 0x3c15124, the outer writer loads the tag and value
  from +0x1cc0 and +0x1cc8. It passes 28 bytes from 0x7ba5b6,
  `partial_liquidation_cooldown`, at 0x3c15141. The
  [compact checkpoint](../RE-009-node115-rmp-risk-settings-root/)
  supplies a separate cooldown observation at different offsets.
* At 0x3c1539d the outer writer selects +0x1d38 for the call at
  0x3c153ac to 0x3d35550. That writer passes `pt` from 0x7ba6dc to
  write_str at 0x3d35586. It emits the key `prp` at 0x3d357a3, then passes the
  23 bytes `PriorityRateDelayParams` and field count six at 0x3d357ca
  to serialize_struct at 0x419a000. At 0x3d35a47 and 0x3d35a4b it loads the
  tag and value at +16 and +24 of the nested record. The call at
  0x3d35a63 passes one byte from 0x7bae46, `A`.

The helper checks the byte at serializer +11. Zero skips key emission.
Otherwise it saves xmm0 across write_str and continues on return tag 2.
A different tag returns the key error without emitting a value. Tag 1
in the original r8 selects the tail jump at 0x3d34e21. The other arm
writes MessagePack nil (0xc0 at 0x3d34e4c) with a capacity check and a
growth failure path. The compiled Rust and the 0xcb marker in the
[tail destination](../RE-007-risk-borrowed-f64/) support Option<f64>.
The ordinary None tag is zero. Other non-one bit patterns take the
same native branch, with no claim they are valid Rust values.
The nested path is `pt.prp.A`. The existing
[reader model](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/exch.rs)
suggests an optional duration there. The encoder alone does not
establish its unit or the precise source type.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e), Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. No captured or built image runs.
The fetch can be skipped with the locked crates cached. Use a fresh
output directory. After the builds, just repeat check.py to replay.

```sh
p=research/work-items/RE-009-i3923-abci-option-f64-field
b=research/work-items/RE-009-node115-abci-rmp-f64-serialize-field/probe
cargo +1.95.0 fetch --locked --manifest-path "$b/Cargo.toml"
bash "$p/rebuild.sh" work/abci-option-field
python3 -B "$p/check.py" work/abci-option-field >work/abci-option-field.log
cmp "$p/offline.log" work/abci-option-field.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture used check.py with --save. To reproduce registration
from the base use `bash "$p/register.sh"` then `make catalogue`.
The registration uses the account-scan packet's staging pattern and
routes one row to fp-abci.json. Only the evidence pins go in the index.

## Implementation and comparison

[build.py](build.py) uses the existing MIT ABCI f64 writer harness,
with its four derived structs, changed to optional values and two
observed keys. Other fields supply compilation context only. The
scratch lock switches the same rmp 0.8.14 and rmp-serde 1.3.0 to
repository vendors. As in the vault and risk comparisons, the former
inlines write_f64 and the latter outlines serialize_f64. These are
probe choices. Release builds use overflow checks, 16 codegen units,
opt-level 3, ThinLTO, save-temps and four jobs. The helper's dynamic
key is specific to the observed field calls. No original build graph
or parent layout is claimed.

Two independent builds agree on extracted code, roles, relocation
fields, helper bytes, input digests and unwind records. The object
matches 304/316 raw and 300/300 outside the four R_X86_64_PLT32
fields. Only this FDE matches in the same-size census. The checker
derives destinations from two other functions before comparing
against the field. It applies S + A − P with A = −4 to zero fields.

| Object offset | Role | Witness | Destination | Helper build / node |
|---|---|---|---|---|
| 42 | write_str | 0x44a7470 unique 1270-byte callee | 0x41c6110 | 1117 / 1270 |
| 82 | serialize_f64 | 0x44a7470 unique 486-byte callee | 0x4199450 | 483 / 486 |
| 217 | finish_grow | 0x3d51d10 first two calls | 0x43bd550 | 233 / 233 |
| 303 | do_reserve_and_handle | 0x3d51d10 last two calls | 0x43bd910 | 142 / 142 |

See the [vault witnesses](../RE-010-i3925-vaults-borrowed-f64/)
and [integer encoder](../RE-002-node115-rmp-encode-link/).
The placed [body](bodies.bin) agrees 316/316 without masks. The 24-byte
CIE agrees raw. The 80-byte FDE agrees after placing the CIE distance
and initial PC. There is no LSDA. [census.json](census.json) retains
the object bytes, relocations, differences, helper comparisons, frame
bytes, caller excerpts and both compile controls. Required f64 gives
90 bytes and Option<f32> gives 312. All 316 single-bit changes fail
placed comparison, including the 16 that pass masking. Four wrong
destinations and shortened and extended extents fail too.

## Limits

Only the optional field is credited. Both growth helpers match outside
their own relocation slots here. Their transitive targets, the two
unequal serializer extents, parent bodies, final image layout and the
component denominator remain open. No gate change. Next recover the
1437-byte pt parent at 0x3d35550 and check the optional value in order
against its neighboring fields.
