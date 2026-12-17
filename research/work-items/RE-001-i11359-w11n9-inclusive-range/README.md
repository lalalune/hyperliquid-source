# RE-001 #11359 / #3929: inclusive decoded-request range endpoint

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54` (coordinator/w11 snapshot).
Component: node runtime, range-consumer dependency. Addresses below are ELF VAs.
Only this packet is changed; no completion gate or numeric credit is requested.

## Bounded gap and prior work

The request decoder and positional two-u64 wire layout already belong to
`RE-005-node115-gossip-rpc-request`. `RE-012-node115-gossip-range-bounds`
interprets selected nonwrapped comparisons. `RE-006-i3915-range-partition`
reconstructs and compares the strict sibling at 0x57f2fb0; it also contains a
licensed inclusive source specialization and tests it, but does not compare
that specialization against 0x57f2c40. Those results are credited, not reclaimed.
The snapshot's byte-window registry has no overlapping comparison for the
selected inclusive FDE. Repository address searches found no other complete
comparison; unseen queued work cannot be ruled out.

This packet closes the **complete inclusive function comparison**, including
both wrapped branches, and preserves its caller binding. It does not newly
recover the request decoder, header height field, strict sibling or full range
builder. This is bounded progress on the range side of the assignment; complete
native header height/range decoding remains unfinished.

## Observations

The FDE is `[0x57f2c40,0x57f2d24)`. Its complete body hash is
`0a2e00e8e9db480385469dfb74928d8aef9ff2b16284f7fb5e7e0e657bd0d121`.
`instructions.tsv` retains all its instructions and selected caller windows.
The body has only internal branch targets, no calls, and no referenced external
constants. The rebuilt STT_FUNC occupies its complete text section and has no
relocations. The wrapper's PLT32 relocation binds it to the std `VecDeque`
`partition_point` specialization; the wrapper itself is not compared or credited.

Observed container loads are +0 capacity, +8 pointer, +16 head and +24 length
under the VecDeque interpretation established by the source comparison. Rows
are 24 bytes, comparing the first unsigned qword; the remaining words are opaque.
On a wrapped run, 0x57f2c6e compares the first key of the second physical slice
to the endpoint. `jbe` at 0x57f2c71 selects the second-slice search if that key
is <= the endpoint; otherwise the first slice is searched. The second-slice
result adds the entire first-slice length at 0x57f2d20. Its singleton branch
returns that length plus one. Both search loops use unsigned `cmova` to retain
the earlier candidate and `sbb ..., -1` to include an equal final key.
This explains inclusion of a duplicate run spanning the wrap.

The range builder calls this function at 0x4dce3e3 after the zero flag test at
0x4dce3b2/0x4dce3b5. The endpoint pointer comes from input +8 at 0x4dce39a.
The nonzero flag instead calls the strict sibling. The request consumer's call
at 0x5a5e1a7 reaches this builder. These edges are rechecked only as attribution
context; the full consumer, wire framing and runtime reachability are not new
claims. No height unit is assigned to an opaque key merely because it is u64.

## Implementation and comparison

`range.rs` is an independently written MIT typed projection, using the same
standard-library operation already identified by the licensed strict-sibling
packet. `Row` has a u64 key and two opaque u64 words. The source requires logical
unsigned sorted order. No behavior is promised for unsorted rows or invalid
native allocations; safe VecDeque values enforce storage invariants in tests.
The compiler/sysroot supplies the standard-library implementation under its
existing license. This is a **rust-alloc dependency specialization**, not newly
recovered first-party block logic or copied inferred proprietary source.

Two fresh offline Rust 1.95.0 release builds use ThinLTO, 256 codegen units,
overflow checks, saved objects and PIE relocation model. The complete source
function and complete target FDE are raw-equal, without masks, synthetic bytes,
truncation or padding. No whole-ELF, surrounding caller or ABI equivalence is
claimed. Raw comparison results, source symbol and tool versions are in
`offline.log`. The replay decodes the native bytes statically and executes only
newly compiled Rust tests, never the captured target.

Positive controls cover all physical splits for capacities 1 through 16,
empty/singleton runs, duplicates, unsigned sign-bit and maximum values, and
opaque-word changes. A dedicated duplicate run crosses the physical wrap.
Expected results use linear counts. Every single-byte target mutation and
shorter/longer source extent is rejected. The wrong strict call target is
rejected. A separately compiled `<` mutant fails both raw comparison and the
Rust tests; its expected test failures are preserved in the log. These are
comparison controls, not malformed native-memory execution or vulnerability
research. Wire corruption is outside this function and is not claimed tested.

## Reproduce and results

From the repository root, with local Rust 1.95.0, Capstone and pyelftools:

```sh
python3 research/work-items/RE-001-i11359-w11n9-inclusive-range/replay.py
python3 -O research/work-items/RE-001-i11359-w11n9-inclusive-range/replay.py
make doctor verify
make reproduce
sha256sum -c research/work-items/RE-001-i11359-w11n9-inclusive-range/MANIFEST.sha256
git diff --check
```

No required replay arguments, registry access, target execution, services or
real transaction data. Temporary build directories are created inside this
packet and automatically removed. All retained evidence is textual, no LFS.
`reproduce.log` preserves the inventory/literal reproduction check; existing
inventory files are not changed. No hosted CI or full-node compatibility claim.
The next task remains binding the native block-header height interpretation to
the wire layout, independently of this now-compared range endpoint helper.
