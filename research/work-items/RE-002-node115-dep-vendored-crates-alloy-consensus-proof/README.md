# RE-002 #3929 · Alloy consensus legacy caller boundary on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8bfb832d39260c14121e8cb9d18e0cb0d185b0b3. All addresses are ELF VAs.

## Source identity

The ten paths agree with RE-002-node115-vendor-inventory and the first
directory offset and count in RE-002-build-provenance. The ELF has 58
RELATIVE references with matching string lengths. The log projects their
distinct line/column pairs into src/node115-db/vendor/alloy-consensus-2.1.1
and records SHA-256 per file. Its VCS metadata identifies crates/consensus
at 7ac706c5fb3510ab648518e16dba0e29d5b7aeb7. This is a comparison tree.

There is a concrete discrepancy in block/header.rs. Eleven unsigned branches
in 0x14268e0 and one in 0x432b940 reach Location loads and calls through
the same overflow helper slot. At the recorded columns, zero of 12 local
lines start with `length += `. All 12 do at target line minus three, the
unique perfect shift in [-20,20]. For example 296 maps to 293 (extra_data)
and 455 to 452 (length_of_length). This challenges exact source layout.
Comments, upstream revision or local edits could explain it. No private
behavior or particular fork follows from the shift.

## Native boundary

The summary in RE-002-i3929-alloy-rlp-vendor-census emphasizes decode.
Its actual compiler record at pool offset 6035 names encoded_for_signing.
Three direct callers and the following data flow support the TxLegacy
specialization. This is static analysis only.

| Caller site | 289-byte entry | RDX table | +0x38 slice | +0x48 byte | shared growth target |
|---|---|---|---|---|---|
| 1756bc3 | 1725c50 | 640d1c0 | 172d7a0 | 17289d0 | 16e0cd0 |
| 22dfd25 | 29867d0 | 6443500 | 2a02bd0 | 29f8410 | 231e050 |
| 5ae7178 | 59f9c40 | 64b7ae0 | 5aaa050 | 5a8f9f0 | 5963a10 |

The verifier checks indexed FDE starts and lengths against the raw PC-relative
.eh_frame records and decodes complete extents. All three entries call
0x14328c0 (legacy.rs 114) and 0x1432bd0 (331), with their own checked
addition at 339. The latter helper saves RDX in R15, loads R12 and RBP
from the two table slots and issues two terminal byte calls with ESI=0x80.
This agrees with the two RLP zeroes in legacy.rs lines 104–105.
The slot at +0x50 aliases +0x48 in all three tables. Signed versus unsigned
byte method identity is ambiguous. The slice and byte slow paths independently
call the same 142-byte FDE within each row.

## Coordinator candidate

At the base revision neither windows nor extent_mismatches in byte-coverage.json
overlap [0x5a8f9f0,0x5a8fa3a). Propose these **74 bytes** under foundation,
vendored-crates:bytes, as an Alloy boundary dependency. Reuse the published
bytes 1.11.1 BufMut::put_i8 compiler record node115-i3929-hse2-17289d0
from RE-002-i3929-harness-same-extent-wave2/bodies.bin at offset 192.
70/74 raw, 70/70 fixed. Only R_X86_64_PLT32 at +59 (width four, addend -4)
differs. The call at +58 reaches 0x5963a10 just like 0x5aaa050+92.
The other two byte writers and all three Alloy windows are existing credit.
No registry or gate changes.

## Evidence

Change types: non-ui

Test results: Python 3.12.3, Capstone 5.0.7. From the repository root run

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-alloy-consensus-proof
make doctor
make verify
python3 "$P/verify.py" > work/ac.replay
cmp "$P/offline.log" work/ac.replay
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Proof of change: offline.log reports all three raw comparisons and all
12 displacement fields per Alloy entry (241/241 fixed after excluding
12 four-byte compiler relocations). It records target references and
RELATIVE addends, including data pointers. XOR controls reject a changed
store at +16 and a changed call displacement at +59 even though masking
alone accepts the latter.

Runtime logs: offline.log contains static replay only. Both pools are
archived rustc 1.95.0 ThinLTO outputs, checked against census hashes.
The Alloy harness pins 2.1.1 with alloy-rlp 0.3.16 and bytes 1.12.2.
The separate w2b harness pins bytes 1.11.1. See the logged lock checksums.
No fresh Cargo build or version uniqueness claim. The archived records
lack full linker symbol bindings. Allocator, unwind, growth internals,
remaining vtable slots, private caller ownership and original flags stay
open. No captured execution or whole-node equivalence.
