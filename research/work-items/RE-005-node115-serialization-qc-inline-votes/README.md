# RE-005 QC decoder with inlined vote map at 0x2e3c2e0

Serialization, #3929 / #3907. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `55710c1d70` plus the [grouped decoder packet](../RE-005-node115-serialization-grouped-records/README.md).
Static analysis only. This is the previously unregistered destination
of the call at 0x2e41b9f. The 494-byte caller-side QC implementation
at 0x5968d20 delegates collection construction to a separate function.

## Evidence

The 985-byte .eh_frame FDE at ELF VA 0x2e3c2e0..0x2e3c6b9 has a
0x128-byte local stack allocation. Direct calls into the decoder occur at
0x232b3e6, 0x2831a61, 0x2cdc26a, 0x2e3c700 and 0x2e41b9f. The first
five calls inside the body read u64s through 0x2cd7ac0, followed by the
32-byte read at 0x2cd7ca0. The error niche is 0x8000000000000001.

* At 0x2e3c451 a RIP-relative LEA passes [the address and signature reader](../RE-005-node115-serialization-addr20-signature-decode/README.md)
  0x29357b0 in rdx to the vector reader 0x232d270. Tag 18 selects
  success. The element stride is 96.
* Counts 0 and 1 skip sorting. Counts 2 through 20 use insertion sort
  0x26c75f0. From 21, slot 0x64e88d8 resolves to driftsort_main
  0x4f39140. At 0x2e3c4b0, 0x2318520 compares the first 20 bytes
  of adjacent rows and swaps on equality before removal. Stable sort
  and this swap preserve the last original value per address.
* At 0x2e3c4c4 the retained count determines storage. Up to 64 rows
  use a deque and 0x24d0960. Larger counts use the tree constructor
  0x239fc90. The cleanup path uses slot 0x64df4a0 resolving to
  0x635de30 and 0x63f0a50 (_Unwind_Resume@plt).

## Implementation and comparison

[qc.rs](qc.rs) uses the previous packet's grouped pair, with a function
pointer for decoding rows, a separate sorted-unique constructor and an
upstream sort specialization in [support.rs](support.rs). The latter
hosts the same comparator and row layout across a crate boundary. These
source boundaries are inferred. The [negative build](offline.log) replaces
the comparator with a local closure. Its drift call is PLT32 instead of
GOTPCREL and the body shrinks to 984 bytes.

[records.json](records.json) records the compiled symbols, FDEs, raw
differences and each destination. [bodies.bin](bodies.bin) contains the
unlinked caller followed by its dedup helper. Across the one selected
serialization window, zero whole bodies are raw-equal, one qualifies
after relocation masking and zero are unmatched. The 925/985 raw-equal
bytes include all 925 non-relocation bytes. Only the four-byte fields of
12 PLT32 calls, one PC32 LEA and two GOTPCREL calls are masked. The
checker verifies opcode, symbol family, addend -4, decoded target and
both GOT RELATIVE records. No operands are placed. The caller is the
only qualifying same-size FDE. The helper at 0x2318520..0x2318713
is 499/499 raw-equal without relocations. It has an identical sibling
at 0x5b2d7c0, already measured in the [validator packet](../RE-005-node115-serialization-l1map-validator-decode/README.md).
Neither receives new credit here.

Both .eh_frame_hdr entries agree. The existing unwind verifier matches
66 CFA bytes across both FDEs, the zR helper CIE, the caller zPLR CIE
outside its personality pointer (slot 0x64efa28), and all 26 LSDA bytes.
It removes the object's four trailing CFA padding bytes on the caller.
No vtable references occur in these windows.

## Reproduce

From the checkout root, Linux x86-64, Python 3.12.3, Capstone 5.0.7 and
rustc 1.95.0. The script builds the same fork rlib as the grouped packet,
the [Wave 5 allocator shim](../RE-005-node115-serialization-codec-wave5/harness/jem_shim.rs)
(edition 2024, one CGU) and support rlib. Other crates use edition 2021.
All use opt-level 3, overflow checks and v0 mangling. The binary crate
uses 16 CGUs, PIE relocation model and --emit=obj. No final executable.

~~~sh
p=research/work-items/RE-005-node115-serialization-qc-inline-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest tests.test_serialization_qc_inline_votes_115 -v
objdump -d -Mintel --start-address=0x2e3c2e0 --stop-address=0x2e3c6b9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2318520 --stop-address=0x2318713 artifacts/node/115/hl-node
~~~

Two fresh builds agree. Flipping the first byte, last byte and each of
the 15 displacement fields individually fails verification. Regenerate
with `python3 -B "$p/rebuild.py" --write --controls` and register with
`python3 -B "$p/rebuild.py" --register`, then `make catalogue`.

## Limits

The comparison establishes a serialization specialization for a consensus
type. Other than dedup, destination checks do not establish that transitive
helpers or allocator behavior match in this build. Original type names,
link placement and component-wide identity remain open. Next compare
the caller at 0x2e3c6c0 and its distinct timeout-vote row layout.
