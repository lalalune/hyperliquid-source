# RE-009 #3923 · Which rows does the live round producer remove?

ABCI call path, Foundation map method. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 4a9d2d9ef5. All addresses are ELF virtual addresses. Static only.

## Evidence

In [the producer](../RE-009-node115-abci-round-input/README.md)
at 0x2c71eb0, the mode byte loaded from +0xb9a at 0x2c73518 survives
both iterator setup paths. At 0x2c7367e two conditional moves select a
batch count at rsp+0x1e8 and a length threshold at rsp+0x180.

| Mode | First length that enters removal | Pop attempts | Rows left at threshold |
| --- | ---: | ---: | ---: |
| 2 | 3 | 2 | 1 |
| other | 38 | 30 | 8 |

These are conditional on reaching the test. The loop at 0x2c736e0 gets
a key pointer and a mutable record from 0x262e340. On the selected path
0x2c738ba calls entry on the map at the record base, followed by
0x2c738c4 calling 0x2423900. An eight-byte quantity is added through
the returned pointer. The caller checks the date span before batching.
The failure at 0x2c7477e binds the string at 0x465a95 to Chrono's
NaiveDate subtraction overflow and the Location at 0x63fc148 to
chrono/src/naive/date/mod.rs 2061:38. This supports the date interpretation
of the four-byte key. The subtraction helper uses slot 0x64e0aa0.

For a nonempty map reaching 0x2c73b0c the caller takes and zeros the
word at record +0x40, compares the length at +0x18 unsigned against
the threshold, then on or above threshold calls 0x2dcfda0 at 0x2c73b4e
once per attempt. EAX zero skips the addition. Otherwise RDX is added
to the accumulator. Carry takes the reporting path through 0x64e4ea8
with l1/src/qtys/mod.rs 835:1, then clamps to u64::MAX if it returns.
Only nonzero totals go to the output pair path at 0x2c736ae.
[compiled.json](compiled.json) records 181 caller instructions and
the object bytes, field lists, placements, unwind and controls.

## Reconstruction and comparison

[probe.rs](probe.rs) specializes the repository L1Map with Chrono
0.4.38 NaiveDate and an opaque u64 quantity. It extends the approach of
[history pop](../RE-009-node115-abci-history-pop-first/README.md)
to the live producer. A deque pops its front. A tree pops its least
key, then collects its remaining entries into a deque if its new
length is below 32. Thus 33 to 32 stays a tree and 32 to 31 demotes.
For sorted compact rows both paths remove the oldest key.

| FDE start | Operation | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: |
| 0x2dcfda0 | Pop | 703/719 | 703/703 |
| 0x2dbbe70 | Entry | 931/962 | 930/930 |
| 0x26e0e60 | Occupied removal | 138/166 | 138/138 |
| 0x23451e0 | Collect | 590/641 | 585/585 |
| 0x2450bb0 | Owning tree step | 906/938 | 906/906 |
| 0x2423900 | or_default | 358 vs 216 bytes | extent mismatch |

Six full functions tested together. Zero raw-equal, five relocation-qualified
(3,426 bytes), one unmatched. Only the 719-byte pop is new, allocated
to Foundation. The other four already have comparisons. Among 20 FDEs
of length 719 only this one qualifies. Repeated builds agree. Only the
41 four-byte PC32, PLT32 and GOTPCREL fields with addend -4 are masked.
Placing them at measured destinations reproduces all five bodies. Pop
and entry share the very same collector and step symbols in this build.
The assertion, Locations and dynamic slots are checked. FDE CFI agrees
after ignoring trailing zero padding. Four LSDAs agree, and removal
has no LSDA. The verifier rejects altered opcodes and displacements
in the four LSDA-bearing bodies. Changing the cutoff to include 32
changes byte 323. Popping the back yields 703 bytes, halving value
width yields 687. NonZeroI32 gives identical object text for these five
functions, so the bytes alone cannot establish the original key type.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, rustc 1.95.0 (59807616e) and LLVM 22.1.2.
The verifier builds the vendored Chrono dependency with Cargo
`+1.95.0 build --release --offline --locked -j4 -p chrono` through the
existing bridge retain probe manifest and lock. It compiles the probe
to objects in temporary directories under work/. The [offline log](offline.log)
contains flags and stdout. Cargo warns about Chrono's bench cfg.

```sh
D=research/work-items/RE-009-node115-abci-round-pop
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay20.log
cmp "$D/offline.log" work/replay20.log
python3 -B -m unittest tests.test_abci_history_pop_first_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Limits

The previous [or_default placement](../RE-001-node115-l1map-pairs/README.md)
is separate. Its raw negative here is retained. Deeper tree removal,
allocation and reporting implementations, full CIE and personality,
original type names, mode meanings, producer identity and ELF layout
remain open. No vtable was identified in these five bodies. No gate
change. Next trace the output pairs from 0x2c73bf6 to their consumer.
