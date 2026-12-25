# RE-005 #3912 · Buffered action readers and delayed byte-sequence fallbacks

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference revision is `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Which types
and Rust call boundaries account for these eight unregistered bodies in the
[function inventory](../RE-010-node115-action-wire-function-inventory/inventory.tsv)
at that revision?

## Evidence

The addresses below are original ELF VAs with exclusive ends. The executable
LOAD segment maps `0x1419300` to file offset `0x1418300`. The recorded spans
use complete .text FDEs, a call to the start and an equal-length optimized
Rust STT_FUNC. [comparison.json](comparison.json) preserves caller
instructions' addresses, assembly-level operand destinations, source and
target SHA-256, every raw difference offset, CIE/CFI, LSDA, relocation fields,
constants, jump tables and helper comparisons. [bodies.bin](bodies.bin) is the
concatenation of compiler object bodies. No node code was run.

| Target | FDE | Rust specialization | Raw equal | Fixed equal |
| --- | --- | --- | ---: | ---: |
| `0x18138b0..0x1813d09` | `0x1086ec0` | DelayedAction, inline broadcaster rejection | 976/1113 | 969/969 |
| `0x2f98810..0x2f98cc9` | `0x11c2ef4` | DelayedAction, both fields outlined | 1085/1209 | 1077/1077 |
| `0x399b640..0x399bf06` | `0x122f6c8` | EvmRawTxAction, JSON error | 2025/2246 | 1998/1998 |
| `0x3a14ee0..0x3a15a5d` | `0x1231b70` | EvmRawTxAction, MessagePack error | 2692/2941 | 2669/2669 |
| `0x3a651e0..0x3a66b53` | `0x123334c` | SetGlobalAction, JSON error | 6133/6515 | 6087/6087 |
| `0x3b5c2e0..0x3b5c71f` | `0x123b13c` | SpotDeployAction, MessagePack error | 972/1087 | 943/943 |
| `0x3b5e6b0..0x3b5eaef` | `0x123b4fc` | UserOutcomeAction, MessagePack error | 971/1087 | 943/943 |
| `0x47eafa0..0x47eb51f` | `0x12cb95c` | DelayedAction, inline ID rejection | 1263/1407 | 1255/1255 |

### Struct and enum dispatch

The five 92-entry Action switch tables are at `0x79a23c`, `0x79a3ac`,
`0x79a51c`, `0x79a68c` and `0x79a880`. The last is 132 bytes after a
different, 33-entry JSON table. The checker follows the signed 32-bit entry,
the selected block and its E8. It validates the field count, name and
length for both struct cases.

- Index 8 passes `EvmRawTxAction` at `0x7d2b45` and one field,
  `data` at `0x648ad18`. The JSON callers at `0x36ba38c` and
  `0x36c1318` reach `0x399b640`. The MessagePack callers at
  `0x36b8124`, `0x36bc68f` and `0x36be98f` reach `0x3a14ee0`.
  These are buffered Content decoders. Tags 20 and 21 select the sequence
  and map paths. Both bodies inline the derived one-field logic including
  missing, duplicate and invalid identifier paths.
- Index 25 passes `SetGlobalAction` at `0x7bbd20` and four fields at
  `0x6475f70`. Both calls (`0x36b9b59`, `0x36c0aa9`) reach
  `0x3a651e0`. The `pxs` reader at `0x3aa3ff0` dispatches to
  `0x396a2a0` with the newtype visitor. Changing the previous price
  vector to `UnvalidatedVec<SetGlobalOracleKindMap>`, which wraps
  `UnvalidatedCollection<Vec<_>>`, closes the size gap. The last
  three fields have defaults. This body is an independent comparison
  only because a newer registry already covers it.
- Indices 27 and 79 pass the output pointer and buffered Content directly
  to the two 1087-byte enum readers. Each accepts an owned or borrowed
  string or a map with one entry at this layer. The calls at `0x3b5c49b`
  and `0x3b5e86b` lead to the separate variant visitors `0x3b3a5a0`
  and `0x3b49960`. Each reader uses three error assignments with a
  different 64-bit value, `0x8000000000000010` or `0x8000000000000003`.
  The 16 and four strings at `0x643f048` and `0x643fa38` are separate
  controls for the recovered variant names. The 1087-byte bodies do
  not load those tables.

### DelayedAction

The three 9824-byte callers start at `0x18edd30`, `0x31ed0f0` and
`0x4acfff0`. Their E8s at `0x18eeffe`, `0x31ee3be` and `0x4ad12be`
reach the first, second and last rows above. The six-field expectation
string, 20-byte user, 240-byte Action and two-word ID agree with the
[writer's layout](../RE-005-node115-delayed-action-wire/README.md).
The error path writes the discriminant 2 to the result. The input has
a current byte pointer, end pointer and checked count at offsets 0, 8
and 16. The reported overflow Location is
`serde_core/src/de/value.rs:1096:17`, the SeqDeserializer counter.
In rmp-serde 1.3.0, decode.rs:608, a bin value encountered while
deserializing a struct is visited through this byte sequence. Each
element supplies an unsigned scalar. A scalar fails the user reader,
so these paths do not establish successful delayed-row decoding.

The first two Action sites load a byte into ESI and call `0x2bd8480`
or `0x36bd1f0`. At `0x47eb03f` RSI instead points to the iterator.
`0x4e11020` reads its next byte and handles exhaustion itself. The
ID rejection is inline in this last copy. The broadcaster rejection
is inline in the first. [row.rs](row.rs) uses `Option<u64>` for the
expiry projection. These fallbacks cannot distinguish a transparent
expiry wrapper, and do not prove its source name or normal decoding.

## Implementation and comparison

The MIT Rust harness reuses the repository's
`node115-alt-trading-action-deserialize` and
[typed fixed bytes](../RE-011-alt-evm-decoders/harness/p/src/lib.rs).
The [previous patch](../RE-008-i3912-oid-global-set-readers/actions.patch)
supplies defaulting and the map wrapper in a private copy.
`content.rs` instantiates the actual payloads over Serde 1.0.229.
The private Serde copy inlines `ContentDeserializer::deserialize_enum`
and outlines the derived `visit_enum`, modeling the direct call observed
above. The two scalar builds use a copied derive with inline(always) on
the selected deserializer and [the unsigned rejection](unsigned.rs.in)
from the ordinary `visit_u8` to `visit_u64` to `invalid_type` path in
serde_core/src/de/mod.rs:1422–1459. These attributes test recovered call
boundaries. Original source attributes and codegen units remain inferred.

[negative.tsv](negative.tsv) retains earlier whole-extent failures and
the two body hashes for each. The `c16` probe used the prior patch, one
price wrapper and unmodified Serde. Its enum readers were 1114 bytes.
The `ident` and `broad` probes requested inline deserialization alone,
leaving `Visitor::visit_u8` as a call. The final 16-unit builds preserve
the desired error branches. The replay rejects changed fixed bytes,
LSDA bytes, string contents and jump-table entries. The Rust-only tests
also exercise sequence length, malformed fields, one-entry map errors,
the two scalar rejections and truncated bin8 input.


## Reproduce

Run from the repository root on Linux x86-64. The original probe and clean
rebuild used rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0,
GNU c++filt 2.42, Python 3.12.3 and pyelftools 0.32. The crate graph
comes from the locked RE-010 harness. [deps.sh](deps.sh) follows
RE-005-i3912-json-vote-register for serde_json 1.0.152. The generated
lock has SHA-256
`72aabfe58d6c53bd517146b98b0e2428bbe4dfa337c2e3501bc50c4c773c9ae7`.
Cargo runs with one job and offline sources. Rustc uses opt-level 3,
overflow checks, 16 codegen units, ThinLTO and saved objects. The
object-only comparison skips final linking. Separate local Rust test
binaries use opt-level 1. The only files written outside a chosen work
directory by the commands below are the comparison files when explicitly
using `--write`.

```sh
p=research/work-items/RE-005-i3912-run1-buffered-readers
bash "$p/build.sh" work/run1-verify
python3 -B "$p/check.py" --build work/run1-verify
python3 -B "$p/check.py" --candidate work/candidate.json
python3 -B tests/test_action_wire_run1_buffered.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The optional `--candidate` writes an unregistered shard and leaves the
registry unchanged. `--build DIR --write` regenerates the saved comparison.
The fast checker needs the authenticated ELF and the packet, with no
compiler, host registry or compiled helper libraries.

## Results and limitations

Of eight selected bodies, zero match raw, eight match outside recorded
relocations, and zero remain unmatched. The raw total is 16,117/17,605.
The fixed total is 15,941/15,941. Only the 416 four-byte PC32, PLT32
and GOTPCREL fields are excluded. Addends are -4 except for three
SetGlobal jump-table PC32 values (72, 56 and 88 in instruction order).
All reported CIE/CFI and LSDA checks pass. The resulting seven candidates
span 11,090 bytes, 9,984 raw and 9,854/9,854 fixed. This scoped result
has no whole-component denominator.

Resolved data checks cover constants, slices, jump-table addresses,
vtable headers with method targets, panic Location paths, lines and
columns. The verifier checks GOT locations and the explicit external
memcpy symbol. Each helper record distinguishes extent disagreement,
missing or ambiguous definitions and fixed-byte agreement. The latter
does not recursively validate those helpers' own pointer targets.
Dynamic calls through the underlying byte buffer and the final allocator,
linker layout and unwind runtime remain unproven.


[offline.log](offline.log) compares the first probe and a clean, locked
rebuild. The source-body hashes, relocation records, CIE/CFI and LSDA
agree for every row. The clean build also remaps the source paths of
panic Locations to the paths in #115. No byte is patched to do this.
The two EvmRawTxAction bodies contain inlined, derived wire-field logic
within a shared Serde specialization, as in the earlier
[SetGlobalAction comparisons](../RE-008-i3912-oid-global-set-readers/README.md).
The enum bodies are specialized Deserialize implementations on the
first-party action types. There is no additional credit for general
Serde or allocator routines.

Remaining size gaps in this build include the enum visitors (1196/62386
and 316/16156 compiled/target), the delayed Action reader at
`0x36bd1f0` (9011/8959), the next-element reader at `0x4e11020`
(11044/11018), two Action drop bodies (4735/4179 and 4735/4314) and the
SetGlobal helpers `0x3989910` (481/257) and `0x3b62a40` (399/374).
The third Action drop and two shared Content helpers do not have unique
definitions across linked units. These results concern this build even
where another packet has a closer or matching helper. No whole-program
behavior, identity or acceptance gate is claimed. A next step is to
reconcile the 26-byte next-element reader gap with the direct call from
`0x47eb03f` while retaining this visitor's unwind and scalar error paths.
