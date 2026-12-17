# RE-010 · Exchange outcome records in book and user calls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. The MIT changes in
`src/exchange/src/outcome.rs` and `src/exchange/tests/outcome.rs` ask
which input tags suppress a payload, when the exchange pauses and which
addresses enter the affected set. This extends the [two status
conversions](../RE-010-node115-exchange-outcome/README.md) to the three
remaining observed handlers at the same source position. The [user action
study](../RE-010-node115-user-outcome/README.md) covers upstream user
operations separately.

## Caller evidence

The three diagnostic LEAs select 0x644d798. Its relative relocation
points to 0x445ed1, `l1/src/exchange/impl_outcome.rs` line 355, column 50.
[records.json](records.json) contains the complete handler bytes, hashes
of the surrounding FDEs, file offsets, caller slices and mutation results.

| Handler FDE, exclusive end | Call VA | Reject when | Otherwise |
| --- | --- | --- | --- |
| 0x2c267b0..0x2c269a6 | 0x22e9a72 | first little-endian dword equals 3 | 0x1a2 at +0, 80 unchanged bytes at +8 |
| 0x2c26590..0x2c267a9 | 0x22e9eb3 | first little-endian word equals 0x1a3 | 16 zero bytes at +0, 112 unchanged bytes at +16 |
| 0x2c269b0..0x2c26b7a | 0x283be27 | CL differs from 0x25 | 0x1a2 at +0 |

0x22e8390 constructs Some(address) from the 20 bytes at incoming RDX
and saves the owner from R8. The direct paths at 0x22e8404 and 0x22e8451
write qword 3 with a byte 0x21 or qword 2 with a 72-byte record. A later
failure at 0x22e9a41 also writes 3. At 0x22e9a7f only 0x1a2 enters the
payload path. It then compares the full first qword with 2 at 0x22e9aed.
The unequal branch passes through 0x22e9dba to 0x2c22790. Its output
at stack +0x570 becomes RCX for the second conversion. A reserved word
is written e.g. at 0x2c22b31. At 0x22e9eb8..0x22e9f4e the caller copies
the 112 bytes from +16 and reads the outer low byte separately. Hence a
forwarded inner error and a failure of the conversion itself remain
distinguishable at its return. 0x283bde4..0x283be33 supplies the previous
byte or literal 0x25 and compares the resulting word with 0x1a2.

The failure paths set +0x2a8 before reporting code 4 via 0x64e4ea8.
Only option byte 1 and a nonzero 20-byte address reach the ordered lookup
at +0xb78. Equality bypasses insertion. A vacant slot reaches 0x26dc590,
which allocates a first leaf or calls 0x1c64f90 before incrementing the
length. All three write rejection 0x155. The second writes it at +16 with
an outer 128-bit value of one, the others at +0. The Rust methods model
this distinction with Result and expose only the live payload. Names
such as preparation are inferred from the call order.

## Evidence

Change types — non-UI. Offline use only. From the repository root with
cached dependencies run the following commands.

```sh
M=research/work-items/RE-010-node115-exchange-outcome-carriers
python3 -B "$M/verify.py"
python3 -B research/work-items/RE-010-node115-exchange-outcome/verify.py
(cd "$M" && sha256sum -c MANIFEST.sha256)
```

Test results — 5,455 target/Rust comparisons, zero differences. Each
record path has 1,091 paired forwarding and failing cases. The byte
path has 1,091 cases including all 256 values. Across the three paths
36 full-leaf insertions split the root. All 17 in-memory byte mutations
changed the comparison, including moving the final 16-byte payload load
back by one chunk. The input includes synthetic high bits to distinguish
word, dword and qword tests without implying reachability in Rust enums.

Proof of change — [verify.py](verify.py) interprets authenticated bytes
including both insertion helpers. The diagnostic hook checks the location
and records code, flag and pre-insertion count. Other contracts are normal
node allocation, memcmp, memcpy and memmove. [compare.rs](compare.rs)
receives the entry, record, flag, optional address and initial keys. It
prints the logical result, flag, diagnostics and final sorted keys. The
interpreter also checks input preservation, return pointer and B-tree
capacity, key order, uniqueness and length.

Runtime logs — [validation.txt](validation.txt). Full streams under
`work/exchange115/carriers/{inputs,target,rust}.txt` have recorded
SHA-256 digests. Default replay checks the archive. Only an explicit
`--save` rewrites it. This does not cover the upstream operations, deeper
trees, allocator failure, unwinding, dead padding, linked helper identity
or whole-FDE source identity. No byte credit or gate change.
