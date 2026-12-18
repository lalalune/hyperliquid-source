# RE-009 #3923 · Which payload does the optional ABCI observer measure?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 755e5a0945. All addresses are linked ELF VAs. Static only.

## Evidence

Live ABCI 0x22ec9b0 calls the envelope through GOT 0x64e4f28 at
0x22ecfcd. Its [envelope](../RE-009-node115-abci-action-envelope/README.md)
calls 0x36c5720 at 0x38d9215 before constructing the fixed part.
The returned bytes account for the remaining length.

The child FDE [0x36c5720,0x36c5a73) selects a signed-offset table at
0x79b570. The selector subtracts 134 from the first qword, with index 20
on borrow. This is the same niche as the [92-arm serializer](../RE-005-node115-action-serialize-dispatch/README.md).
Re-deriving that serializer's names and codes from the target gives two
special cases in the child's own table.

| Index | Variant | Entry | Call via GOT | Resolved destination |
| --- | --- | --- | --- | --- |
| 14 | Order | 0x36c594c | 0x64e8f90 | 0x37b97a0 |
| 52 | MultiSig | 0x36c593d | 0x64e8f88 | 0x3d37e80 |

Both receive the address of action +8. The returned word at rsp selects
error propagation unless it is 418. When it is 418, a capacity at rsp+8
equal to 0x8000000000000000 branches to 0x36c576d. Another capacity
bypasses the general encoder and returns the supplied vector. This supports
a Result containing an optional vector. Whether both helpers can actually
return the absent case is unresolved.

All other 90 entries reach 0x36c576d, including 20. At 0x36c5784 a newly
allocated byte is set to zero. The call to 0x36b1600 at 0x36c57d5 receives
a serializer with configuration dword 0x400 and following byte zero. Its
failure path selects 193 at 0x36c58c6. Success reaches 0x36c5837 with two
vectors, the single zero byte first. This identifies a compact MessagePack
fallback with a zero prefix. A build changing to named MessagePack stores
0x1000400 instead. This distinction is specific to this caller. No general
claim about other MessagePack consumers or action signing follows.

## Compiled comparison

[payload.rs](payload.rs) uses the earlier MIT enum and payload stand-ins.
The two special calls are external declarations. The probe is compiled to
objects only. [measure.py](measure.py) resolves the compiler's 92 PC32 table
entries against its own function, follows each to the first call, and compares
the three possible routes to the native table. All agree. Each substitution
with another route is detected. Target offsets are kept separately from
compiler offsets in [comparison.json](comparison.json).

The parent remains unmatched at **814 vs 851 bytes**. For example, the
probe uses a 0x118-byte frame and separate result stores. The node uses
0x100 and a shared return at 0x36c58ca. The 90 direct fallback cases also
partition differently across the three equivalent initialization blocks.
There is no truncation, body credit or assumption of equal exception paths.

The same object build contains three matching immediate callees. Each
is a complete STT_FUNC compared with a complete FDE. Only four-byte ELF
relocation fields are excluded. Two builds agree.

| Callee | Native bytes | Raw equal | Equal outside RELA |
| --- | ---: | ---: | ---: |
| 0x36b1600 tagged serializer | 10,621 | 8,838 | 8,773 / 8,773 |
| 0x3d9e820 concatenation | 406 | 371 | 370 / 370 |
| 0x36cf290 two-vector cleanup | 48 | 40 | 40 / 40 |

[compiled.bin](compiled.bin) keeps both parent candidates and the three
children. The serializer also equals the earlier unplaced compiler body.
Its 462 fields are checked with the earlier resolver, including the other
92-entry table at 0x799f5c. Concatenation and drop are supporting comparisons
only. Their downstream bindings and unwind records are outside this check.
All three have prior windows. No new registration or gate change.
Next recover the shared return and the extra free at 0x36c585b.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0.
The script uses the locked Wave 20 harness offline, three Cargo jobs,
16 code generation units, optimization level 3, overflow checks and ThinLTO.
No captured code or probe executable is run. [Offline log](offline.log).

~~~sh
p=research/work-items/RE-009-node115-abci-action-payload
python3 -B "$p/measure.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

Pass `--write` to regenerate the two comparison files.
