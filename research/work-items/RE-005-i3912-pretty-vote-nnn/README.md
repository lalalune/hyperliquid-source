# RE-005 #3912 · VoteGlobal nnn at 0x471f170

Action-wire, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of the pretty tagged newtype path. One vendored
serializer specialization. No extra credit for callers or helpers.

## Evidence

In the FDE at 0x36aef70 the call at 0x36b0549 passes Action, VoteGlobal,
type and VoteGlobalAction to 0x46bd4e0. Its block at 0x46bda79 adds eight
to the payload address, moves the tagged writer to rdi and payload to rsi,
then calls 0x471f170 at 0x46bda83. The following jump goes to 0x46beb02,
which clears eax and returns through the common epilogue. The preceding
ee string load belongs to another arm.

The .text FDE spans [0x471f170, 0x471f4a6). Decimal offsets are relative
to the start. The delegate at +0x40 supplies indentation state. Increment
overflow at +26 reaches +796. The first entry uses key writer 0x4713ba0
at +111 and escaped contents 0x46708b0 at +223. The second entry loads
the slice at 0x7da359 with length three, nnn, and passes the payload in
rcx to 0x4653d90 at +285. On close, the empty indentation slice at +397
takes a distinct edge to +527 that stores the current length again.
Nonempty indentation uses memcpy through rbp at +440. Return at +526
does not supply a success value.

Relative to 0x4653d90, +36 reads the second word and +40 the first.
At +89 a first word of one selects a call to 0x46ef580 at +98 on the
second word. The other branch reaches +158 and writes null at +182.
This supports the Option of Quantity model for valid inputs. No claim
about invalid discriminants, original field type or what nnn counts.

## Build and comparison

[driver.rs](driver.rs) specializes serde's tagged newtype method for the
constant key and the project Quantity. Its unused variant index is a
placeholder. The target's caller discards the result. The probe uses
expect for this in-memory writer, with a separate Result-returning control.
No panic on a failed allocation or general error contract is inferred.
The control inserts xor eax,eax at +512 and has 824 bytes. A ThinLTO
experiment with a generic forwarding function gave 820 and folded the
empty indentation path into the main capacity check.

[build.sh](build.sh) uses rustc 1.95.0, one codegen unit, overflow checks,
no LTO and inline hint threshold 225. In isolated copies it exposes serde
1.0.229 TaggedSerializer, inlines the method and binds the first key and
value before separate writes. [profile.py](profile.py) adapts the
[borrowed writer profile](../RE-005-i3912-pretty-force-epoch/profile.py)
for serde_json 1.0.154, using the inner writer to open the object,
direct delimiter writes, outlined entry and separate digit conversion.
No edits to the vendor tree. The original compilation settings are unknown.

Two clean builds reproduce [bodies.bin](bodies.bin), the unlinked section,
and [census.json](census.json). Of 822 bytes, 735 agree raw. All 734 bytes
outside 22 four-byte PC32, PLT32 or GOTPCREL operands with addend −4
agree in both object and linked comparisons. The CIE, FDE length, range
and CFI instructions agree excluding the CIE distance and initial PC.
Neither has LSDA. The replay flips one bit per byte, checks each masked
mutation changes its destination and rejects a truncated body.

The escape helper agrees off its own relocations. Key, entry and reserve
have compiled/node lengths 515/520, 344/354 and 127/142. The three panic
destinations reached via relative GOT slots have matching lengths and CFI,
with no object comparison for these external helpers. The diagnostic
paths and lines differ. The linked memcpy slot resolves to GLOB_DAT on
both sides. No vtable dispatch observed. Nested dependencies, final
relocation values and whole-ELF identity remain open. No gate change.

## Reproduction

From the root with fresh directories, cached locked dependencies and the
Linux x86-64 tools recorded in [offline.log](offline.log). Neither ELF
is executed.

```sh
d=research/work-items/RE-005-i3912-pretty-vote-nnn
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/lane29/na
bash "$d/build.sh" work/lane29/nb
python3 -B "$d/census.py" --builds work/lane29/na work/lane29/nb
python3 -B "$d/census.py"
```

To regenerate, append `--write` to the two-build comparison and refresh
the manifest. Registration on the unregistered base uses
`python3 -B "$d/register.py"` and `make catalogue`.
