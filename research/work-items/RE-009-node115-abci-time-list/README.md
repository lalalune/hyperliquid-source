# RE-009 #3923 · Which tree receives a 40-byte time and list record?

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d894d8519a. All addresses are linked ELF virtual addresses.
Static analysis and independent Rust test binaries only. Partial identity
evidence for one complete FDE. No gate change.

## Evidence

The [vtable census](../RE-009-node115-abci-vtable-census/targets.tsv)
leaves 0x262f520 open. At 0x2485cc9 the parent 0x2485bd0 advances 40
bytes and at 0x2485ccd it loads descriptor 0x6430680. Its drop, size,
alignment and two methods are 0x24b6b90, 40, 8, 0x262f520 and 0x262f4d0.
The method at +32 allocates two 24-byte slots. The method at +24 spans
[0x262f520,0x262f763) per .eh_frame FDE 0x112596c.

* The visitor returns 1 for a leaf and 3 for an outer count other than
  two. At 0x262f55a it tests the first child for absence (minimum i64
  plus one). A missing child takes a 1944-byte allocation, platform
  detection, two IV loads and the 32768-byte [buffer constructor](../RE-009-i3910-a-leaf-buffer/README.md)
  at 0x141ad30. The copy at 0x262f633 precedes stores of minimum i64,
  the pointer and a final word of 1. The probe retains this observed word.
  Its meaning, including whether it is merely unused storage, is unknown.
* 0x262f651 calls through 0x64df5a0 to the [packed time visitor](../RE-001-node115-abci-buffered-leaves/README.md)
  at 0x141b1e0 on offset zero. Only return code 4 proceeds. The probe
  reserves 16 bytes before the vector. Only 12 of these are established
  time input bytes.
* The second slot is a **one-child branch**. If absent, the allocation
  at 0x262f66d creates it with an empty child. An existing branch must
  have length one. The +16 input goes to a two-slot list constructor
  at 0x3d66de0 only if the inner slot is absent. The call at 0x262f6ce
  drops the old option via 0x41c70d0. The replacement is installed even
  on the landing pad at 0x262f726. The list visitor at 0x3d6b420 supplies
  the final status. Its +96 step at 0x3d6b4b6 agrees with capacity times
  96 at 0x24b6b9d..0x24b6ba5 in the outer drop. The descriptor load at 0x3d6b495 selects 0x647a600, with size 96, alignment 8 and methods 0x3d3eaf0 and 0x3d3ea50. Row contents are opaque.
* 0x262f748 handles unwinding after reserving the box. It releases
  0x798 bytes via 0x64df4a0 before resuming. Allocation failures use
  separate box and vector paths via 0x64df490 and 0x64df498.

## Implementation and comparison

[fixed.rs](fixed.rs) uses BLAKE3 1.7.0, std BufWriter and
tikv-jemallocator 0.6.0. As in the [leaf study](../RE-001-node115-abci-leaf-constructors/README.md),
reserving the box before initializing it preserves allocation order.
The first two insertions replace a known None. The innermost insertion
retains Option drop glue. Inlining the unary helper's source directly
in the caller gave 586 bytes in exploration. Retaining a separate inline
helper and taking the option drop address reproduced all 579 bytes
after placement. This identifies a working code generation context.
Original syntax and production compiler flags remain unknown.

Two rustc builds agree on the unplaced STT_FUNC, relocations, IV and
unwind record. [bodies.bin](bodies.bin) contains only compiler output.
[census.json](census.json) records the hashes, raw comparison, target
edges, helper extents, both unwind programs and all 16 four-byte RELA
fields. There are 515/579 equal raw bytes, 515/515 equal outside fields,
and 579/579 after resolving S+A-P in a separate buffer. Eight GOTPCREL
and six PLT32 fields use -4. Two PC32 references use -4 and +12 on the
same IV symbol. Both 16-byte halves match the compiler's BLAKE3 object.
One match among 96 equal-size target FDEs. No helper or twin credit.

The CFI program and LSDA agree. The personality remains symbolic in the
build versus target 0x5cad7b0. The no-op linker retains unlinked objects.
Time and list operations are Rust ABI boundaries with local wrappers
for the two direct list calls. Their target roles are checked by address,
descriptor, stride and prior comparisons. This probe does not establish
callee implementation identity, linked exception metadata, allocator
closure, all descriptor users, actual dispatch or whole-ELF equivalence.

## Reproduce

Run from repository root on Linux x86-64 with rustc 1.95.0 and the
Python packages listed in [offline.log](offline.log). The existing
locked harness supplies only the two dependencies. Use a clean build path.

```sh
p=research/work-items/RE-009-node115-abci-time-list
h=research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness
cargo +1.95.0 fetch --locked --manifest-path "$h/Cargo.toml"
bash "$p/run.sh" > work/time-list.log
diff -u "$p/offline.log" work/time-list.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

For initial generation use `bash "$p/run.sh" --write` and then
`bash "$p/register.sh"` on a registry without this entry, followed by
`make catalogue`. The comparison rejects one bit change at each of 515
unmasked positions, each redirected operand and a shortened frame.
A 16384-byte buffer control keeps length 579 but fails comparison.
Four tests at opt levels 0 and 3 exercise layout, wrong kinds and counts,
first-error propagation and reuse after list failure. Their callback
doubles test the reconstruction only. Neither captured executable ran.
Next trace descriptor 0x647a600 selected by the list at 0x3d6b495 to
resolve the contents of the 96-byte rows.
