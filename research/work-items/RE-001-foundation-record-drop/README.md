# RE-001 #3906 · Where does the fourth cleanup path come from?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 16a103c42a. Follow the [176-byte record collector](../RE-001-foundation-record-collect/)
and [bulk loader](../RE-001-foundation-unwind-pair/) into destruction
of individual rows. Which aggregation of fields accounts for the
exception paths as well as the two locked decrements?

## Observations

These three complete .text FDEs are the entire peer set for the one
post-ThinLTO STT_FUNC. Addresses are ELF VAs, ends exclusive. The
direct E8/E9 scan found 13 calls, listed by site in [census.json](census.json).

| Range | Calling FDE starts | Calls | Drop at row +128 | Drop at row +8 |
|---|---|---:|---|---|
| 0x230eae0..0x230ebae | 0x2313020, 0x243a7b0 | 4 | 0x22fa5f0 | 0x2315db0 |
| 0x24b4d50..0x24b4e1e | 0x24ae430, 0x24b98a0, 0x2501670 | 7 | 0x24aa600 | 0x24b6d00 |
| 0x2781e60..0x2781f2e | 0x2825260 | 2 | 0x2775670 | 0x2784530 |

The first call in all three goes to 0x2cdb600 on the field at
row +88. Two locked decrements at pointer offsets +88 and +96
have slow exits through 0x64e4cb0 → 0x5a8b950 and 0x64e4ca8 →
0x5a8c0f0. In each pair of distinct helper targets the 270-byte
[forwarder sender](../RE-012-node115-channel-sender-drop-twins/)
calls 0x2ccf910 at +0x29 and the 203-byte container calls 0x244be40
at +0xb6. These nested edges are checked separately. No equality
claim for the full helper bodies. The +8 transfer is a tail jump
on success and a call on unwind.

## Interpretation and controls

[app.rs](app.rs) models a counted sender, an additional 48-byte
owner and an 80-byte owner. The counted sender and 48-byte owner
share a containing field. The drop order differs from storage order.
A flat control has the same sizes, offsets, drop order and first
200 bytes, but loses the fourth panic_in_cleanup call. Grouping the
fields reproduces the 206-byte body and 60-byte exception table
in all three cases. Each object CFI stream has four additional
trailing DW_CFA_nop bytes. The grouping is a layout hypothesis.
The external Rust callbacks stand for potentially unwinding drops.
Their bodies, the queue payload and the private record type are
unresolved. No foreign ABI, callback implementation or vtable
identity is inferred.

[census.py](census.py) checks the ordered bindings per instance,
including -4 addends, opcodes and all four-byte PLT32 and GOTPCREL
operands. Each target rejects ±1 shifts and lengths, all 1,648
single-bit mutations and 14 field redirects. Substituting either
peer's helper destinations at +0x4a, +0x5d, +0xa2 or +0xaa passes
a masked comparison and fails the binding check. The records retain
the negative body, raw differences, unwind streams and destinations.

Three relocation-qualified ranges, zero raw-identical or unmatched.
Each has 155/206 raw and 150/150 outside 14 fields. Totals are
465/618 raw and 450/450 outside 42 fields. Only one 206-byte source
body is stored. Credit is limited to rust-core dependency code.
No gate change or linked-image claim. Next check the block order
in the 203-byte container at 0x2315db0.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python 3.12.3
with assertions, pyelftools 0.33 and Capstone 5.0.7. The [build](build.sh)
uses the rustc 1.95.0 sysroot, ThinLTO with three downstream codegen
units, LLVM import limit 10 and overflow checks. The allocator and
comparison functions reuse the MIT [promotion probe](../RE-001-foundation-map-promotion/).
The no-op linker leaves callbacks unresolved. No captured or probe
code runs. Two builds must agree on all downstream object hashes.

```sh
p=research/work-items/RE-001-foundation-record-drop
d=work/record-drop-replay
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" > "$d/replay.log"
cmp "$d/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
