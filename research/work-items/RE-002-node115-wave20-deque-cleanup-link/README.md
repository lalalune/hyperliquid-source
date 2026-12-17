# RE-002 · VecDeque cleanup, bcmp and Arc release calls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [Wave 20 B census](../RE-001-node115-wave20-unattributed-b-census/)
at `89c90ff4a905403e50b34e2b739516c263c65c4d` supplies the original
rust-core IDs and complete FDE extents. The start at `0x5cfca70` is
reserved for separate Tokio-specific evidence.

| Placement | bcmp | VecDeque | Arc | Bytes equal before | Bytes equal after |
| --- | ---: | ---: | ---: | ---: | ---: |
| Independent | 5 | 22 | 0 | 2,147 | 2,508 |
| Finite | 0 | 32 | 54 | 12,044 | 13,416 |

## Independent placements

[Replay](rebuild.py) verifies the locked release ThinLTO objects, their
symbols, source bytes and relocation geometry. Five sections reference
the distinct bcmp GLOB_DAT slot at `0x64df9f8`. A disjoint set of 53
caller FDEs predicts 22 VecDeque drop bindings through the [argument
matching rule](../RE-002-node115-wave20-vec-cleanup-link/). Require
unwind, cleanup, a separate helper followed by deallocation, and a
matching rdi argument expression between that call and the measured
drop call. GNU objdump verifies instruction and FDE boundaries. The
[independent report](linked-comparison.json) records caller addresses
and exact call sites. The [source-linked bodies](linked-code.bin)
agree in every position.

## Finite placements

Without checking the argument expression, 11 of the remaining 32
VecDeque sections get misleading candidates. Rebuild each against
2,633 separate FDE starts with possible vector or deque field loads and
a test or comparison. The [finite report](finite-comparison.json)
keeps the misses and address set.

Screen disjoint FDEs of 24–2,048 bytes for an atomic decrement at offset
eight followed by a GOT call or tail jump to sdallocx. This leaves 166
RELATIVE slots as Arc::drop_slow hypotheses. The single-helper section
reproduces 36 callers. At `0x4c29980` that rule first failed. All
18 two-field callers reject every single-slot placement.

The [Rust probe](arc_pair.rs) uses two distinct Arc payloads with a
potentially unwinding destructor. An earlier probe with Vec payloads
omitted the unwind edges and produced 45- and 53-byte functions.
The new object-only probe emits 103- and 105-byte functions identical
in unlinked bytes, offsets, kinds and addends to the B compiler
sections, with two different drop_slow symbols. The second is repeated
on the cleanup path. The probe is compiled without running or linking
the external destructor hook. Enumerating 192 ordered adjacent GOT
slot pairs finds three distinct winning pairs. Retain both the
original and alternative compiler symbols. This establishes a
compatible field layout. It does not identify the original payloads.

The [finite archive](finite-code.bin) has one full match per caller
across 93,688 trials. Every trial starts from zeroed compiler operands
and computes binding plus addend minus field address. No masks apply.
Changing one binding breaks all 113 matches across both archives and
changes 371 positions. Call-target bodies and whole-node equivalence
remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-deque-cleanup-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_wave20_unattributed_b_115.py -v
```

Use `--evidence-root` for a separate Wave 20 research/work-items
directory and `--deps` for saved B release objects. Two release object
sets gave identical reports with rustc 1.95.0. No captured program ran.
Rust sections retain the [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
