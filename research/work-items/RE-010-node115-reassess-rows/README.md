# RE-010 #3924 · ReassessFees map construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `b3cb0dcbab751c3ec8fcfe678eb7c0809c62bdc7`.
Static question: which row survives a duplicate key, and does the 64-row
cutoff act on incoming or distinct rows? One action-dispatch builder and
four foundation dependency extents qualify. No gate change.

## Observations

All addresses are linked ELF VAs. Each range is a complete decoded FDE
with an incoming call and corresponding Rust STT_FUNC size. The [scope
inventory](../RE-010-node115-action-dispatch-scope/scope.tsv) lists the
builder at 0x4dbfd70 as private to the two upper ReassessFees handlers.
This supports the component allocation for the specialization. Original
crate ownership is unknown. The three call sites are checked individually.

| Path | Handler | Call site | Builder |
|---|---|---|---|
| Recording | 0x54c6f10 | 0x54c727c | 0x4dbfd70 |
| Timed | 0x54c7b10 | 0x54c7e7c | 0x4dbfd70 |
| Central | 0x2bed270 | 0x2bed5bb | 0x2d55bf0 |

At 0x4dbfd70 the sort skips lengths below two and uses insertion sort for
2 through 20. At +0x2c the builder calls 0x5b2e160, then reloads the
length from +16 and compares it with 64. At +0x30 of that callee the
comparison covers 16 bytes and another four at offset 16, at stride 48.
On equality the exchange at +0x71 puts the later row into the earlier
slot. Owned buffers in the discarded rows use capacity at row +24 and
pointer at +32, with a 152-byte allocation stride. The unwinding deque
drop shows the same layout. This supports a 20-byte key and vector-like
value. The element contents, alignment and business meaning are unresolved.

## Reconstruction and comparison

The MIT [exchange probe](../RE-010-i3919-exchange-l1map-from-rows/probe/)
provides the generic L1Map, allocator shim and locked build. In temporary
copies the verifier specializes the upstream sort to `[u8;20]` and
`Vec<[u64;19]>` and substitutes [upper.rs](upper.rs) or
[central.rs](central.rs) as the consumer. These are layout witnesses.
The stable sort plus swap-on-equal dedup keeps the **last** incoming value.
Sixty-four distinct rows still use a deque shrunk to fit. Sixty-five
select a BTreeMap. The named collector, producer and sink are opaque
boundaries. No linked library or captured artifact is executed.

| Complete interval, exclusive end | Role | Raw equal | Equal outside fields |
|---|---|---:|---:|
| 0x4dbfd70..0x4dbfe83 | shared upper builder | 245/275 | 239/239 |
| 0x231a7a0..0x231a96c | central Vec dedup | 452/460 | 452/452 |
| 0x5b2e160..0x5b2e32c | upper Vec dedup | 454/460 | 452/452 |
| 0x2de20b0..0x2de21d8 | central deque drop | 284/296 | 284/284 |
| 0x4decfa0..0x4ded0c8 | upper deque drop | 284/296 | 284/284 |

There are three distinct compiler bodies for five disjoint extents,
1,719/1,787 raw equal, 1,711/1,711 equal outside 19 four-byte fields.
No fully raw-equal functions. Both upper callers count once together.
Only 275 bytes go to action-dispatch. The two dedup copies use rust-alloc
and the two drop copies rust-core. The [census](census.json) preserves
all bytes, raw differences, names, fields and normalized frames. Two clean
builds per profile agree. CIE, CFA, personality and LSDA agree on all
five using the repository unwind comparator.

Only compiler RELA operands with addend -4 are masked. The upper PLT32
destinations in call order are dedup 0x5b2e160, BTreeMap construction
0x516a5e0, deque shrink 0x580a550, insertion sort 0x53e7f20, deque drop
0x4decfa0, resume 0x63f0a50, Vec drop 0x4deaf70 and resume again. The
GOTPCREL sort at field +0xe2 uses 0x64e8140 resolving to 0x4f42680.
The dependency fields all reference 0x64df4a0 resolving to 0x635de30,
consistent with sized deallocation. The resume PLT jumps through
0x64ee178, checked against the dynamic symbol. The upper LSDA routes
shrink failure to +235 and the sort and dedup cleanup sites to +256.

## Negative central comparison

0x2d55bf0..0x2d55d2a additionally copies three input words for 0x231f240.
The central probe requests inlining of both map constructors. It reaches
314 bytes, 274 raw equal and 272/274 outside fields. **No registration.**
The cleanup stack displacements at +279 and +300 differ. The compiled
drop symbols also occur in reverse order relative to the two linked
targets. The compiler describes a dedup cleanup over [70,80), absent in
the target. Shrink unwinds to +272 in the build and +293 in the target,
while the sort has the opposite mapping. Both LSDA records are retained.
The central direct calls at +0x4b and +0x12d independently bind the two
dependency windows. None of these comparisons covers the gathering logic.

## Reproduction and limits

From the repository root on Linux x86-64 with Python 3, Capstone,
pyelftools and rustc 1.95.0. The [verifier](census.py) invokes
`cargo +1.95.0 rustc --quiet --release --offline --locked -j4 -p exch --lib -- -Csave-temps`
in fresh copies with a private target directory and
`RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"`.
The existing probe uses ThinLTO, 16 codegen units, level 3 and overflow
checks. Only relocatable objects are compared. The [tests](cases.sh)
compile the same map module separately with the standard test allocator.

```sh
p=research/work-items/RE-010-node115-reassess-rows
mkdir -p work
python3 -B "$p/census.py" > work/rows.log
cmp "$p/offline.log" work/rows.log
bash "$p/cases.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) includes versions and negative results.
All 1,787 one-bit target mutations and 19 symbol substitutions fail.
Tests exercise layout, 0/1/2/20/21 inputs, distinct counts of 64/65
and duplicates crossing the threshold. Full caller, other helper, vtable,
relocation placement and whole-image identity remain open. Next isolate
whether whole-function visibility of dedup removes the extra central
unwind edge without inlining the sort.
