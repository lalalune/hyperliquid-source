# RE-005 #3912 · Owned GovPropose serializer

Component `action-wire`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `120f0989056f10690d71bf72f5fde8537d040ba5`, plus the
RE-005-i3912-tagged-order-arms packet's ELF and comparison functions.
Does the same-size Rust candidate also reproduce the writers called by
the owned MessagePack arm? Static Linux analysis only.

## Observations

ELF VAs, exclusive ends. At 0x36b4e79 within 0x36b3f80 the dispatcher
advances the payload by eight bytes. It supplies Action, GovPropose, type
and govPropose, then calls 0x44b4a70 at 0x36b4ede. FDE 0xebf62c spans
0x44b4a70..0x44b4ea2 in .text. See census.json for the caller bytes,
literal addresses, complete CIE, FDE range and instructions, relocation
records, differences, direct helper checks and second-level operands.

The byte at writer +0x1b selects 0x87 for 1 or 0x97 for 0 at
0x44b4a8b..0x44b4aa0. Key writes check this flag. The seven entries
include the tag. The four signatureChainId words at payload offsets
0x48 down to 0x30 feed the integer formatter at 0x44b4bb4.
The title and description pointer/length pairs are at +8/+16 and
+32/+40. At 0x44b4cf5 the nonce comes from +0x50. The call at
0x44b4d0b passes its key and length to 0x44f77c0. Seven capacity
branches call the same reserve helper. The six direct targets are
listed below. No helper is registered here.

| Direct target | Inferred operation | Full bytes | Raw equal | Relocations |
|---|---|---:|---:|---:|
| 0x41c6610 | write_str | 532 | 506 | 8 |
| 0x3ee76a0 | serialize_uint | 332 | 311 | 6 |
| 0x467f2d0 | Chain | 689 | 653 | 9 |
| 0x3c31230 | GovCategory | 725 | 697 | 9 |
| 0x44f77c0 | nonce serialize_field | 133 | 125 | 2 |
| 0x43bd910 | reserve | 142 | 130 | 3 |

## Reconstruction and controls

The MIT driver instantiates the repository's node115-alt-trading-action-serialize
Action with an owned Vec writer and struct maps. The other field users
exercise shared generic writers. They do not identify an original schema.
The compiler partition is a hypothesis. The release build uses the locked
RE-010 harness (serde 1.0.229, rmp 0.8.14 and rmp-serde 1.3.0), rustc
1.95.0, optimization level 3, overflow checks, ThinLTO and saved objects.

Two clean builds with 18 codegen units agree on the unlinked body, operands,
bindings and comparison records. One selected function, 988/1074 raw bytes,
986/986 outside 22 four-byte PC32 or PLT32 operands (addend -4). Both
linked and unlinked code qualify. Zero raw-identical, one relocation-qualified,
zero unmatched in the registered selection. Each unmasked byte flip and
truncation fails. Masking alone accepts altered destinations, so each of
the 17 calls and five literal references is also checked separately.

All six helpers agree outside their own relocation fields in both object
and linked form. CIE and FDE programs agree throughout, excluding the CIE
distance and initial PC. No LSDA or vtable dispatch in these seven bodies.
The nonce writer has three same-named objects with lengths 133, 133 and 241.
Only candidates agreeing with the linked call target are accepted. The two
133-byte matches yield identical comparison records. The Chain table at
0x7d3f8c selects offsets [26, 213, 91, 152] and GovCategory at 0x7b389c
selects [26, 235, 101, 166]. All eight offsets match after resolving signed
table-relative entries.

With 16 units the unlinked outer body is identical but reaches a 650-byte
write_str instead of 532. With 17 units the outer body is 1058 bytes.
The separate 16-unit SendToEvmWithData probe at 0x44cac50 has the correct
1214-byte extent but fails at offsets 714 and 715. The target loads a dword
from +0xb4, while the candidate passes the field address. No credit for it.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
GNU nm 2.42, cargo and rustc 1.95.0. Use fresh work directories.
No captured or rebuilt node program is run.

```sh
p=research/work-items/RE-005-i3912-owned-gov
bash "$p/build.sh" work/gov5a
bash "$p/build.sh" work/gov5b
python3 -B "$p/census.py" --builds work/gov5a work/gov5b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Add `--write` to the two-build command to regenerate census.json and
bodies.bin. Registration uses `python3 -B "$p/register.py"` and
`make catalogue`. offline.log contains the build summaries and checks.

## Remaining gaps

The 37 helper operands are recorded separately. The memcpy import agrees.
The GOT pointer at 0x64e4d08 reaches 0x2eabb50 (558 compiled vs 398 target
bytes) and the nonce writer calls 0x3d51450 (926 vs 901). The location
record at 0x647af08 differs in path length. Matching lengths at other
second-level destinations do not establish equivalence. Final placement,
transitive bindings, full behavior and the component denominator remain
open. No gate change. Next test whether inlining the AddressEncoding
serializer into the field writer reproduces the value load at 0x44cac50+714.
