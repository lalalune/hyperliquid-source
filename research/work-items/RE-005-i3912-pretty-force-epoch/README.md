# RE-005 #3912 · ForceIncreaseEpoch in pretty JSON

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base c2f57259cd. One full writer FDE, no helper credit or gate
change. The question is how the map and both numeric fields are passed
and which error checks survive optimization. Static analysis only.

## Evidence

All addresses are ELF VAs. FDE 0xe8b1d8 covers [0x421c5b0, 0x421c89f).
The dispatch at 0x36aef70 adds eight to the payload pointer and calls
the writer at site 0x36afff8. The caller records in census.json check
the addresses, contents and lengths of Action, ForceIncreaseEpoch,
type and ForceIncreaseEpochAction in the node and build. The small
build's outer enum layout and dispatch are outside this comparison.

Offsets below start at 0x421c5b0. The tagged struct call at +40 takes
a count of three. The result test at +50 separates tag 2 from the two
success states. The comparison at +93 sends tag 1 to the syntax path.
The three key calls resolve to 0x4713ba0.

| Key | Key call | Payload | Value call |
| --- | --- | --- | --- |
| validatorsAndSignatures | +116 | Base pointer at +177 | +183 to 0x3c6f410 |
| newActiveEpoch | +217 | 64 bits at byte 32 loaded at +281 | +285 to 0x43cdf40 |
| nonce | +310 | 64 bits at byte 40 loaded at +374 | +378 to 0x43cdf40 |

At +188 a nonzero collection result branches to the return at
0x421c7ed before the value-present flag is set. At +388 an empty map
skips closing indentation. On the nonempty path the test at +403 sends
zero indentation depth to the subtraction overflow path at +738.
The delimiter calls at +438 and +566 pass newline and closing brace.
The load at +465 takes memcpy through slot 0x64df508 for the call at +504.

The 207-byte helper at 0x3c6f410 multiplies three ring positions by 104
at +112, +119 and +126. Its call at +197 enters 0x4606ce0. In this
1,902-byte traversal, 0x460700a supplies lengths 66 and 32 before the
call at 0x4607026 to 0x3ee7590. The call at 0x46070dd reaches
0x46e1120, the nested writer from RE-005-i3912-pretty-signature.
The observations support a sequence of hash and signature pairs.
The exact private types and validation policy remain inferred.

## Implementation and comparison

driver.rs reuses the repository's L1Map, Hash and UnvalidatedCollection
and models the two numbers with one u64 wrapper for JSON. No signing
or key material is involved. Other variants provide compile context.
The model uses the RE-010 rmp0814 harness lockfile and a temporary copy
of vendored serde_json 1.0.154. profile.py specializes borrowed writers,
outlines the key, decimal, delimiter and sequence writes, and handles
raw tokens before explicitly projecting the ordinary map. This build
profile is an experiment. The private compiler inputs remain unknown.

Two independent builds with rustc 1.95.0, ThinLTO, checked overflow,
optimization level 3 and one driver codegen unit agree on the full
object section, relocation records and linked checks. The object
matches 657/751 bytes raw. The object and linked writer match 647/647
outside 26 four-byte PC32, PLT32 and GOTPCREL operands, all with
addend -4. census.json records each operand and destination. CIE and
CFI agree after excluding the CIE reference and initial PC. Neither
writer has an LSDA.

Removing the explicit map projection preserves length but changes
+93 and +96 from cmp/je to test/jne. The conditions agree on 0 and 1.
The preceding test already handled 2. Replay rejects truncation and
flips one bit per byte, checking that every masked mutation changes
the resolved operand. The two panic locations point to ser.rs at
664 and 2032 in the node, 691 and 2047 in the profile.

## Limitations

The map helper, 434-byte decimal writer, syntax helper and two panic
bodies agree off their own relocations. The decimal writer's three
table references resolve to the same 200 digit bytes on each side,
and its copy uses the same memcpy slot as the parent. Syntax exception
metadata remains open. Tagged struct, key, delimiter and reserve
helpers have different lengths. The map helper's traversal destination
is 4,059 bytes in the build. Deeper calls, data, external code and
linked placement remain open. No vtable edge identified in the writer.
Next isolate the nested pair serialization in that traversal and
compare it against 0x4606ce0. No whole-ELF or runtime equivalence claim.

## Reproduce

Use Linux x86-64 with binutils, pyelftools and locked dependencies
cached. Run from the repository root with fresh output directories.
offline.log was produced with the same sources under work/lane25/packet.
The ELF reader and comparison routines come from RE-005-i3912-tagged-order-arms.

```sh
d=research/work-items/RE-005-i3912-pretty-force-epoch
bash "$d/build.sh" work/lane25/epa
bash "$d/build.sh" work/lane25/epb
python3 -B "$d/census.py" --builds work/lane25/epa work/lane25/epb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

To regenerate the evidence add `--write` to the two-build command.
Initial registration uses `python3 -B "$d/register.py"` and `make catalogue`.
