# RE-005 #3929 ClientBlocks pair and callback

Serialization, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The comparison was developed on `cdd7159167e7f7b1d4918be5c5671d4a974aceab`.
Partial identity evidence only. No gate change.

## Reproduce

From the repository root with hydrated inputs and the locked allocator cached,
use Python 3.12.3, Capstone 5.0.7, Linux x86-64 rustc 1.95.0 and Cargo 1.95.0.

```sh
p=research/work-items/RE-005-node115-serialization-client-owners
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest -v tests.test_serialization_client_owners_115
objdump -d -Mintel --start-address=0x4fbad90 --stop-address=0x4fbb008 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5ab7f10 --stop-address=0x5ab7f5a artifacts/node/115/hl-node
```

The probe emits objects only. Neither the capture nor the rebuilt functions
run. `rebuild.py` records the build commands. It reuses the shared-blob
packet's offline locked tikv-jemallocator build, RE-005 scalar harness, and
RE-008 consensus-attachment-reader's byte, blob and attachment functions.
The layout rlib and consumer use shared generics with crate-scoped
RUSTC_BOOTSTRAP. The consumer uses ThinLTO, PIE, 16 CGUs, opt-level 3 and
checked overflow. These are experimental build settings. To regenerate
the records use `--write --controls`. Registration uses `--register` and
the existing upsert tool, followed by `make catalogue`.

## Observations

All addresses are ELF VAs. The serialization-codec-closure inventory assigns
both decoders to serialization. The ownership-client-adapter packet already
matches the smaller function with a pointer-based Rust adapter and supplies
canary tests. The ownership-client-allocation-unwind packet records the
parent's instruction stream and nine exception rows. This comparison rebuilds
the pair with typed Rust results in a single compilation, including the
parent's two fallible allocations and cleanup.

| Complete FDE, end exclusive | Raw equal | Equal outside RELAs | Fields |
| --- | ---: | ---: | ---: |
| 0x4fbad90..0x4fbb008 | 568/632 | 564/564 | 17 |
| 0x5ab7f10..0x5ab7f5a | 70/74 | 70/70 | 1 |

Each has one qualifying match across equal-length FDEs. No twin or helper
credit. `bodies.bin` is the concatenated unlinked output. `records.json`
contains hashes, raw differences, symbols, offsets and all target operands.
The only excluded bytes are four-byte PC32, PLT32 or GOTPCREL fields from
the objects. Each has addend -4, a checked instruction, and an independently
decoded target. The checker follows relative slots, memcpy GLOB_DAT and
the unwind PLT entry. No bytes are placed from the capture.

At 0x5aac96c the caller passes 0x5ab7f10 in rdx to 0x5824f20.
That reader saves rdx at 0x5824f2e and calls r14 at 0x5825046.
The callback calls 0x4fbad90 at 0x5ab7f1b. Tag 18 moves two adjacent
pointers. Other tags move the error payload, including the final qword.
The decoder calls 0x4fb7760 and tests for the high-bit-only sentinel via
negation overflow. At 0x4fbae92 it requests 0x368 bytes including two
counts initialized to one. At 0x4fbaec1 it selects 0x4e04e90 for
0x5824840 (rdx saved at 0x5824851 and dispatched at 0x5824985).
Only tag 18 leads to the 0x28-byte allocation at 0x4fbaf0c.
On vector error the lock decrement at 0x4fbaf71 releases the first
owner with slot 0x64e4f98 resolving to 0x5a8d7c0 on the last reference.

Both CFA programs agree after the existing unwind-wave2 link alignment
calculation. The zR CIE matches and the zPLR CIE agrees outside the
personality displacement, checked by slot. The shared parser compares 60
LSDA bytes through the type table base. The negative filter also requires
the empty specification terminator. This probe compares all 61 bytes at
0x386924 and excludes only the last three object alignment bytes. The two
allocation failures reach distinct cleanup paths at 0x4fbafef (stack block)
and 0x4fbafc3 (pending vector and block owner). Secondary cleanup failures
reach the panic slot. See `offline.log` for repeated builds, one bit flipped
at each of 706 offsets, unwind mutations and a changed list terminator.

## Inferences and limits

The two allocations are consistent with Arc<Block> and Arc<Vec<Attachment>>.
The model constrains the first object to 856 bytes at alignment 8. Its
header, signature, optional proof and map storage are layout stand-ins.
The cleanup at 0x5a50110 visits offsets 0, 0x18 and 0x178, and 0x5a4fc50
visits two map regions. Exact source fields and private crate boundaries
remain unknown. Factoring the vector conversion into its own module recovers
the target register lifetime. The inline control gives 642 bytes.

The block call is an unresolved Rust ABI boundary behind a six-byte thunk.
The attachment, vector and two drop helpers have unequal extents, preserved
in the records. No helper equality, vtable closure, linked unwind placement,
end-to-end behavior or whole-ELF identity follows. No vtable operand was
observed in the selected pair. Next compare the vector and attachment
specializations in this build with the separate RE-008 probes, including
the 40-byte stride and pending-vector cleanup.
