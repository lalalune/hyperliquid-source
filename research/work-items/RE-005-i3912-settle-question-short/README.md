# RE-005 #3912 · Short SettleQuestion2 MessagePack writer

Action-wire, Linux x86-64 node #115, ELF virtual addresses. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT source dce6a79d39. Can a forwarding field serializer recover the
mode check left open by the [two-writer experiment](../RE-005-i3912-settle-question/)?

## Evidence

The 2146-byte OutcomeDeployOperation at 0x2902a60..0x29032c2 loads
`settleQuestion2` from 0x5ff317 at 0x2902d08 and calls
0x29000d0..0x2900297 at 0x2902d33. In the build the PLT32 operand at
+724 names SettleQuestion2. The checker selects the direct
OutcomeDeployAction route. The caller has 1833 raw matches and
1822/1822 outside relocation fields. It already has a window.

At 0x29000f0 the byte at serializer offset 11 selects the map or
array header. The map keys are question, outcomeSettlements and
nameAndDescription. The payload contains the question word at +48,
the collection at +56 and the two strings with pointer and length
at +8/+16 and +32/+40. The final pair has an array header of its own.
At 0x29001dc the node compares the mode byte with one and skips the
last key on inequality. The earlier object compared with zero and
skipped on equality. These agree for valid Boolean values. A byte
of two distinguishes the instructions, without implying such a Rust
Boolean is valid. No control executes the capture.

## Implementation and comparison

[build.sh](build.sh) extracts the same RE-010 serializer and uses the
locked rmp 0.8.14 harness. The baseline reproduces the earlier tuple
struct and its exact negative body. The only source difference between
the builds is wrapping that pair in the existing Plain<T>, whose
Serialize implementation delegates to T. This tests an inlining
choice. It does not identify the original Rust type or compiler units.

The resulting [object bytes](bodies.bin) differ from the baseline only
at +272 and +273. The sequence at +268 changes from
`41 80 7e 0b 00 74 1a` to `41 80 7e 0b 01 75 1a`. Both changed bytes
are outside the mask. One complete FDE matches 399/455 raw bytes and
399/399 outside relocations. Zero raw-equal bodies. The only masks
are ten PLT32 calls and four PC32 string references, each four bytes
with addend -4. No indirect call or vtable operand appears in the
writer. All four strings including UnvalidatedCollection agree.
[comparison.json](comparison.json) preserves hashes, differences,
operands and supporting bodies. The CIE and CFI match on all four
extents, with no LSDA. Replay rejects truncation and mutations to
each boundary, a call opcode, a literal and either Boolean byte.

## Reproduce

Run from the repository root with Rust 1.95.0, x86_64-unknown-linux-gnu,
git history including dce6a79d39 and cached locked dependencies. The
[log](offline.log) records runs using the two previously built dependency
directories from [priced template](../RE-005-i3912-priced-template/).
Omit the second argument to rebuild them. Only static comparisons run.

```sh
p=research/work-items/RE-005-i3912-settle-question-short
for n in c d; do
  bash "$p/build.sh" "work/qfresh16$n"
  python3 "$p/check.py" --objects "work/qfresh16$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

Three of ten call sites reach matching bodies outside relocations.
The map header at 0x25e7670 and array header at 0x25e7940 each match
687/713 raw and 685/685 fixed bytes. The array header is called twice.
Five string calls reach 0x25e8750 (1270 compiled versus 1184 target),
the integer reaches 0x25e9c70 (782 versus 658) and the collection
reaches 0x2271480 (1254 versus 727). Final linking, deeper calls,
data placement and the full unwind graph remain unresolved. Only
0x29000d0 is registered here. No extra credit for the caller, helpers,
or 0x29002a0. No gate change. Next test whether the collection wrapper
can retain the same caller while outlining its set traversal.
