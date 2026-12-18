# RE-005 #3912 · Signature fields in pretty JSON

Component action-wire. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c58ef323ddaee3b95372542327468c2d9a164a48. Does the 990-byte
writer shared by the vote and validator payloads serialize two scalar
fields in memory order and a separate byte? One complete FDE matches
outside relocations. No signing, verification of signatures, runtime
execution or gate claim.

## Evidence

ELF VAs. The .text range [0x46e1120, 0x46e14fe) comes from FDE
0xef76f0. census.json records nine direct call sites with caller FDEs.
Four can be attributed through both action and field literals, checked
at the instruction displacements in callers(). The last column gives
the adjustment to the input pointer before the call.

| Caller | Call | Field | Offset |
| --- | --- | --- | ---: |
| VoteL1HashAction 0x44b6060 | 0x44b61d8 | signature | 40 |
| VoteAbciDigestAction 0x44c4ff0 | 0x44c5168 | signature | 40 |
| RegisterValidatorAction 0x44c69b0 | 0x44c6be7 | coldUserSignature | 96 |
| SignValidatorSetUpdateAction 0x44cca40 | 0x44ccb60 | signature | 32 |

At +99 and +294, 0x4713ba0 receives keys r and s. The first four
word loads visit +24, +16, +8 and +0, the second +56, +48, +40 and
+32. Each word is byte-swapped. Calls at +260 and +456 to 0x3ee77f0
pass a 66-byte output buffer and 32-byte input. Both nonzero results
branch to the return path at +738. The callee references 0x0 for zero,
calls 0x2eabb50 through 0x64e4d08 and uses 0x46708b0 on both string
paths. See RE-002-i3929-idna-icu-smallvec-impl-serde-census for its
separate impl-serde comparison. At +475 the writer advances by 64,
then passes the key v to 0x4662540 at +497. That helper loads one
byte and references the decimal pairs 00 through 99 at 0x7d9d8e.

## Implementation and comparison

driver.rs models two four-limb integers and u8. The type and method
names are inferred. The build uses the repository's unsigned hex
writer with an explicit size check. Its short-buffer error cannot
occur at 66/32 and is a build choice. The node helper has no proven
equivalent size guard. A specialized pretty serializer writes two
struct fields and delegates v to a map entry. The allocator and
function references keep generic arguments visible. profile.py
specializes a scratch copy of serde_json 1.0.154 for borrowed writers
and controls inlining as in the pretty-spot-send packet. The opening
brace also uses the inner writer. A one-unit trial produced 972 bytes,
missing the separate zero-width indentation store. The recorded builds
use two units, rustc 1.95.0, opt-level 3, checked overflow and ThinLTO.

Both clean builds agree. The object matches 904/990 bytes raw. Object
and linked code each match 902/902 outside the 22 four-byte PC32,
PLT32 and GOTPCREL operands with addend -4. CIE and FDE range and
program agree, excluding the CIE distance and initial PC. No LSDA.
The swapped field control is also 990 bytes but fails at +193, loading
+56 instead of +24. Replay rejects truncation and flips a bit in each
byte, checking that every masked change alters its resolved destination.

## Remaining gaps

The 520-byte key helper and three panic helpers agree outside their
own relocations with equal unwind. Source locations in ser.rs move
by eight lines. The 43-byte encode wrapper jumps to a 394-byte
serialize_uint on success, compared with 330 bytes at 0x3ee77f0.
Byte writer and reserve lengths are 344/346 and 127/142 build/node.
These three unwind records also differ. The indirect indentation
copy at +664 uses the memcpy GLOB_DAT slot loaded at +624. No vtable
call identified. No credit for helpers, callers or twins. Nested
bindings, actual external implementations, original library provenance
and linked placement remain open. Next compare the byte writer's
load and reserve order with the vendored 0x4662540 reconstruction.

## Reproduce

Run offline at the repository root with fresh output paths, cached
locked dependencies and pyelftools. build.sh records compiler options
and uses the RE-010 rmp0814 harness lock. offline.log includes the
identical sources staged under work/lane20/packet. The ELF reader
and helper comparison come from RE-005-i3912-tagged-order-arms.

```sh
d=research/work-items/RE-005-i3912-pretty-signature
bash "$d/build.sh" work/sig20a
bash "$d/build.sh" work/sig20b
python3 -B "$d/census.py" --builds work/sig20a work/sig20b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write with --builds to regenerate the records. Initial registration
uses `python3 -B "$d/register.py"` and `make catalogue`.
