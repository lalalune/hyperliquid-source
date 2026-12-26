# RE-002 #11390 · Collecting two owning iterators of 648-byte rows

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. The one new
foundation / rust-alloc window is the complete 789-byte FDE at
`[0x236c710,0x236ca25)`.

## Question and scope

The [exchange inventory](../RE-010-i3919-exchange-owned-inventory/)
identifies the caller at 0x29add80. Its call at 0x29ae383 passes
RSP+0x1d8 in RSI. The child implements a generic allocation, reservation
and iterator handoff. Its row layout comes from the
[existing fold harness](../RE-002-i11390-sysroot-dec25-w1/harness/chain.rs).
Only the collector is registered here. The replay verifies all six
helper FDEs against their prior evidence and excludes them from the count.

This is a static Rust layout and ownership model. The private iterator
representation, original row type, application meaning, exact monomorph
and production compiler flags remain open. The model compiles ordinary
Vec allocation and reservation. Explicit Rust guards make the two phases
of cleanup distinct. Calls to fold and slice drop use opaque boundaries.
Their implementations have independent existing evidence.

## Ownership and cleanup

Each 32-byte input holds an allocation pointer, current cursor, capacity
and end pointer. A null allocation represents absence. Advancing eight
bytes at a time and multiplying by the observed inverse of 81 gives
the count of 648-byte rows. Rust emits that division from pointer
distance. The two counts determine the initial Vec capacity. The
empty case uses the alignment-8 dangling pointer. A second size hint
guards reserve. The fold receives the two iterators and a three-word
write state holding the output length address, current count and data
pointer. The separate standard collection probe checks the length field
at +16 with a compiled Vec getter.

* Before transfer, allocation error handling lands at +551. Each
  present side drops its remaining slice and then frees its buffer using
  capacity times 648. The left and right slice drops at +601 and +664
  have landing pads +737 and +704. The left failure must also finish
  the right side when present.
* Reserve failure lands at +513, drops the pair and joins output cleanup.
  A fold failure lands at +532 and drops only the output. This split
  distinguishes the two ownership phases. The replay compares the
  complete CIE, CFA program, personality, LSDA bytes, all nine call-site
  rows, types and filters.

## Placement and controls

The compiler produces 713/789 raw equal bytes and 709/709 equal bytes
outside 20 ELF RELA fields. Each field must be an initially zero
four-byte displacement with addend -4 on a direct PLT32 call or an
indirect GOTPCREL call. The linker uses one binding per symbol and
writes `binding - 4 - field VA`. The result matches all 789 bytes. Four
GOT contents and the dynamic symbol behind the resume PLT entry are
checked separately. The direct addresses are observed placement
bindings supported by these existing windows.

| Destination | Role | Independent evidence |
| --- | --- | --- |
| 0x2b7ee50 | Chain fold | [526-byte fold](../RE-002-i11390-sysroot-dec25-w1/) |
| 0x231e050 | RawVec reserve | [142-byte reserve](../RE-002-node115-sort-reverse-link/) |
| 0x2307f50 | Paired iterator drop | [249-byte pair](../RE-001-node115-paired-entry-slice/) |
| 0x23000a0 | Output Vec drop | [101-byte vector](../RE-001-node115-foundation-drop-layouts/) |
| 0x2776f90 | Remaining slice drop | [252-byte cleanup](../RE-001-i3929-paired-row-guards/) |
| 0x2826700 | Second iterator on unwind | [68-byte iterator](../RE-001-i3906-iterator-tag-loops/) |

The positive build disables LLVM constant hoisting. Re-enabling it
preserves the length, relocations and unwind records but exchanges
`imul` and `movabs` at +82 and +149. Exactly 30 fixed bytes differ.
The replay checks these exchanges in the separate compiler output.
No instruction is reordered by the replay.

An independent four-codegen-unit build of plain `it.collect()` produces
a 573-byte SpecFromIterNested body. It references Chain::fold and
RawVec reserve but calls the same outlined pair destructor in both
cleanup paths. It provides evidence for the API and a second negative
result. The tests also reject destination swaps, malformed fields,
unwind changes and one-bit mutations across all 789 bytes.

## Offline reproduction

From the repository root with Python 3, the pinned node artifact and
Rust 1.95.0 with the x86_64-unknown-linux-gnu standard library installed,
run

```sh
d=research/work-items/RE-002-i11390-chain-collect
python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
python3 -B -m unittest discover -s tests -p test_chain_collect_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The [allocator shim](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
is reused unchanged. The replay compiles the model twice in fresh
directories and builds both controls. Use `--write` to regenerate
records.json and placed.bin. The tests use archived compiler evidence.
Neither node nor the witnesses are executed.
