# RE-001 #3929 — Execution history selection at 0x292dff0

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2af0f49cbd. The question is which entry the tagged history projection
keeps for a 20-byte selector. All addresses are ELF VAs. Static only.

## Observations

S3 row 33168 has empty attribution. The complete FDE is
[0x292dff0,0x292e221), 561 bytes, no LSDA. See comparison.json for
the target bytes, compiler RELA, CIE and CFA, call chain and operands.

* Six PC-relative references in 0x2af7150 lead to Location records at
  0x6448148 through 0x64481c0. Their R_X86_64_RELATIVE addends all
  select 0x44f5d5, `node/src/consensus/execution_state.rs`, lines
  128, 138, 139, 153, 154 and 155. The call at 0x2af7435 reaches
  [the history producer](../RE-008-node115-execution-history-producer/).
* At 0x2af6de6 selector byte 1 enables a 20-byte copy from +1. The
  producer reads state+0xe38 and puts a pointer to this copy at
  iterator+72. Calls at 0x2af6ee4 and 0x2cfb4b0 reach 0x2cfb470 and
  0x235f5f0. The latter takes the address of the capture slot, advances
  64-byte flat rows and supplies the row and row+24 (or the pair from
  0x238ecb0) to 0x292dff0 at 0x235f689 and 0x235f81d. Both sites
  retry on null at result+24.
* Two loads at 0x292e001 and 0x292e004 recover the selector pointer.
  The first map does no key comparison. For a nonempty unsplit deque
  the halving loop at 0x292e090 selects the last row. For a split
  deque the branch at 0x292e07f selects the first row of the second
  slice. An empty deque gives a miss. The tree arm takes slot zero
  of the first nonempty node on the left path (count at +0x2ca,
  child zero at +0x2d0). The selected row starts with another map.
* Its tree compares 20 bytes via memcmp, using keys at +8, a 12-byte
  value stride, count at +0x16a and children at +0x170. The deque
  calls 0x24c7190, checks the result against length and accesses
  32-byte rows at +20. A hit copies the original outer key and stores
  the value pointer at +24. On a miss only the null pointer matters.

## Inference and ownership

Allocate this first-party projection to consensus based on the selector
data flow and execution_state.rs Locations, consistent with
[RE-008](../RE-008-node115-execution-projection/). The exchange lead in
the L1 tracker list comes via 0x2cfb470. That is an exact-copy placement
of a generic collector with different helpers. Its label alone cannot
identify the closure. The separate node-runtime reference to 0x2af6580
concerns the cutoff of two other histories. No ownership change to the
producer or to any existing window is proposed.

The Rust model represents the unobserved comparison domain by unit and
the opaque payload by three u32 words. This establishes a compatible
layout and lookup, without recovering the original types, uniqueness
invariants or payload meaning. The triple reference models the two
loads through the iterator capture. Moving the selector load after the
first lookup gave 574 bytes in the initial probe.

## Comparison and limits

Two rustc 1.95.0 ThinLTO builds emit the same STT_FUNC bytes and fields.
553/561 raw, 553/553 outside two four-byte fields. Offset 284 is
GOTPCREL to memcmp (GLOB_DAT 0x64dfb50), 451 is PLT32 to the compiled
VecDeque binary search. Its complete 459-byte FDE agrees at 439 raw
bytes and all 439 non-field bytes. All five GOT references resolve to
the same memcmp slot. Both normalized unwind comparisons pass.
The checker rejects a low-bit change at every byte by code or destination,
both one-byte extent changes and a shortened FDE for each body.

Only the selector placement is new. The helper already has foundation
rust-alloc credit. The only other selector match outside the fields is
[0x53d78c0](../RE-012-node115-gossip-validator-publication/), calling
0x57fc1b0. No second placement or helper credit. Bindings use observed
destinations. Linked placement, transitive callers, dynamic library
implementation, other data, vtables and whole-ELF identity remain open.
No gate change. Next compare the collecting iterator at 0x235f5f0.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33. Direct rustc, std and the in-tree L1Map,
no Cargo dependencies. O3, five codegen units, overflow checks,
ThinLTO and a no-op linker. Only object files are analyzed.

```sh
d=research/work-items/RE-001-node115-history-selector
bash "$d/build.sh" work/history-one
bash "$d/build.sh" work/history-two
python3 -B "$d/check.py" work/history-one work/history-two | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x292dff0 --stop-address=0x292e221 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x235f5f0 --stop-address=0x235f91c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2af6dde --stop-address=0x2af6ee9 artifacts/node/115/hl-node
```

Use the checker's trailing `--write` for the report and compiler bytes,
then `--register` and `make catalogue` for the consensus shard.
