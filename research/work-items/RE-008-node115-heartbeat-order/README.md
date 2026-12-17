# RE-008 / #3926 · How does the heartbeat query order and store validator rows?

One consensus window for Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `03277004f0a6849323ff9bb44abe6c78e3a66f72`.
This MIT experiment adapts the [earlier Rust probe](../RE-008-node115-consensus-heartbeat-rows/probe.rs)
and tests a shared sort instantiation as in [the L1Map experiment](../RE-010-i3919-exchange-l1map-from-rows/README.md).
The earlier [373-byte negative result](../RE-008-node115-consensus-heartbeat-rows/unequal.json)
remains intact. The new object has 374 bytes, **347 raw equal, 342/342 equal
outside eight relocation fields**. One relocation-qualified window, zero raw-equal
windows. No additional credit for helpers or matching copies.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3, pyelftools 0.33 and Capstone 5.0.7. The comparator
builds the locked, vendored allocator and sort library offline with Cargo,
then compiles the Rust binary crate to ThinLTO objects only. All rustc
arguments are in [census.py](census.py). No node, visor or model runs.

```sh
d=research/work-items/RE-008-node115-heartbeat-order
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/census.py" >work/heartbeat.log
cmp "$d/offline.log" work/heartbeat.log
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration use `python3 -B "$d/census.py" --write`, then
`python3 -B "$d/register.py"` and `make catalogue`. Registration runs
the repository census registrar against all windows in a temporary copy,
then applies the same registrar to the consensus shard. Only the evidence pins enter the
index. The row goes in `fp-consensus.json`.

## Evidence

[Raw log](offline.log), [compiler output](bodies.bin) and [comparison](census.json)
include the complete object function, hashes, mismatch offsets, RELAs,
helper comparisons and unwind data. All coordinates below are ELF VAs.
The registered heartbeat tracker FDE at 0x5a71e20 passes 96 bytes of
iterator state by address at 0x5a71ec3. Its E8 lands at 0x4d55380.
The FDE at 0x12f2f34 spans [0x4d55380, 0x4d554f6). All 88 instructions
decode through the cleanup path. The rebuilt STT_FUNC fills its section.

The table lists the only masks, four bytes each with addend -4.
Direct transfers have R_X86_64_PLT32. The two slot loads have
R_X86_64_GOTPCREL and checked target R_X86_64_RELATIVE entries.
Every target operand is independently checked against its expected endpoint.

| Field | Target | Inferred operation |
|---|---|---|
| +0x4d | 0x5b72830 | Collect filtered rows into Vec |
| +0x75 | 0x5b2cf00 | Swap equal rows during deduplication |
| +0xb4 | 0x5169120 | Collect Vec iterator into BTreeMap |
| +0xe7 | 0x580ade0 | Shrink VecDeque with minimum zero |
| +0x11e | 0x53eb8e0 | Short insertion sort |
| +0x131 | 0x64eb268 → 0x4f3ca90 | Stable long sort |
| +0x16a | 0x64df4a0 → 0x635de30 | Sized jemalloc release |
| +0x172 | 0x63f0a50 | _Unwind_Resume via PLT and JUMP_SLOT |

The builder skips sorting below two rows and selects the long sort
at 21. Deduplication precedes the comparison against 64 at +0x88.
The conditional jump at +0x8c takes the deque path through 64. Above
that the iterator end uses a 40-byte stride. The stable order and
swap during deduplication retain the last surviving row per 20-byte
key, consistent with the [heartbeat model](../../../src/node115-consensus/src/heartbeat.rs).
The same build reproduces the 357-byte deduplication helper raw and
the tree, shrink and insertion helpers outside their relocation fields.

The FDE instruction stream agrees apart from four extra DW_CFA_nop
bytes in the object. The CIE agrees excluding the personality pointer.
The 28-byte exception table section agrees at 0x3757f8, including
two alignment bytes. The meaningful call-site payload is 22 bytes
after the four-byte header. No vtable dispatch appears in this body.

## Controls and limits

* Instantiating the stable sort upstream reproduces the indirect
  call. Folding the storage decision back into the caller source
  retains the correct length but changes 41 non-relocation bytes.
* Changing the cutoff to 63 changes only +0x8b outside relocations.
  The verifier rejects both one-byte extent shifts in length and one
  low-bit mutation at every position, including the call fields.
* The 96-byte input, output types and crate split are layout and
  code-generation hypotheses. The input uses precomputed age. The
  collector object measures 1,328 bytes against 766 at 0x5b72830.
  Its lookup and age logic remain open. Long-sort implementation,
  allocator, unwind personality and linker placement are not established
  by this comparison. No component identity or behavior gate change.
