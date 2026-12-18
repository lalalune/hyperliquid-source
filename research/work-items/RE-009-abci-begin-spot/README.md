# RE-009 #3923 · Second begin-block result vector on both ABCI paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8310eb9258. Which calls produce the second vector released by
[0x562f0e0](../RE-009-abci-begin-results/README.md)? Two exchange
begin-block dependencies, one Rust alloc fold shape. No gate change.

## Observation

Exclusive ends. [census.json](census.json) records FDEs, call sites,
the vector moves, raw differences, fields, imports and unwind data.
The [projection packet](../RE-009-abci-begin-keys/README.md) identifies
the exchange callers. Both feeds start from ABCI apply block.

| Apply | Wrapper | Begin block | Collect at | Collector | Fold FDE | Spot call target |
|---|---|---|---|---|---|---|
|0x5a06600|0x5483f50|0x54a9c70|0x54af1de|0x5b319f0|0x5864060..0x58641f2|0x5af1060|
|0x5a04e40|0x5483850|0x54b66b0|0x54bba4e|0x5b2e9a0|0x58672e0..0x5867472|0x5af14e0|

The collectors call the folds at 0x5b31ab5 and 0x5b2ea65. Each fold
steps 112 bytes through the input. It copies bytes 0..72 into the first
argument, duplicates the 20 bytes at +88 into the second argument and
output +128, and supplies 0x8000000000000001 followed by the word at
+80 in the third argument. The fourth argument is captured. The reply
goes at output +0 and the 16 bytes at input +72 go at output +112.
The loop copies 160 bytes into the destination and increments its count.
The empty path preserves the initial count. Normal and unwind exits
publish the completed count, skip a zero-capacity allocation and otherwise
free capacity times 112 bytes.

At 0x54a9c70 the returned triple at rsp+0x360 moves to rsp+0x178,
24 bytes into the pair passed at 0x54af329. At 0x54b66b0 the corresponding
move is rsp+0x310 to rsp+0x138 before 0x54bbb99. In both paths zero
length skips straight to packing. The loop reads +120 and +128..148
before advancing 160 bytes. The verifier checks 18 instructions per
path, including the empty branch and all three stores. This connects
the [spot routes](../RE-007-risk-spot-routes/README.md) to the second
vector's cleanup with the 648-byte nested records. The [guarded row folds](../RE-007-node115-row-requests/README.md)
also consume 112-byte inputs and return 160-byte results. Their extra
asset and scope operations distinguish them from these direct spot calls.

## Model and controls

[produce.rs](produce.rs) collects an owning iterator mapped to a Rust
struct with a 112-byte reply and two copied fields. An earlier C-layout
output in a different field order generated 426 bytes. A small variant
model uses the status niche and a seven-word data arm. The producer
limits the reply to 112 bytes inside the 160-byte output. This narrows
the earlier cleanup-only ambiguity without proving the data arm size.
User, key and extra variant meanings remain inferred. The route is an
opaque Rust ABI boundary with a non-inlined forwarder. The verifier
renames that binding for the wide build and follows both real targets
through to their distinct ordinary callees 0x558cc90 and 0x5590380.
The six-byte probe forwarder differs from each 1137-byte target.
Transitive helper identity, full types, final link and execution remain open.

Both complete 402-byte STT_FUNC comparisons give 387 raw equal and
382/382 outside five four-byte fields with addend -4. One body is stored
once. Two disjoint FDEs bind different PLT32 route calls. The other
PLT32 field calls _Unwind_Resume. GOTPCREL fields reference the memcpy
GLOB_DAT slot and twice the sdallocx RELATIVE slot. No vtable is used.
Placement replays every field and requires exact native bytes. CFA and
LSDA agree after personality binding. The equal-size sweep also finds
0x2702ec0 outside this lane, excluded. No credit for collectors or routes.

Each probe builds twice. A one-bit change at every byte fails placement.
Only field mutations pass masking. Swapping route targets passes masking
and fails placement. Selecting the other key word or shifting the extra
variant index yields a 402-byte negative for both paths.

## Replay

Linux x86-64, Python 3.12 with repository dependencies and the locked
offline [allocator build](../RE-009-abci-row-lists/verify.py).
Rust 1.95.0, edition 2024, opt-level 3, overflow checks on, PIE, rlib
object emission, eight codegen units and LLVM inline threshold 100.
No captured code or probe execution.

```sh
d=research/work-items/RE-009-abci-begin-spot
rustfmt +1.95.0 --edition 2024 --check "$d/produce.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/spot73fresh.log
cmp "$d/offline.log" work/spot73fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5864060 --stop-address=0x58641f2 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x58672e0 --stop-address=0x5867472 artifacts/node/115/hl-node
```

On a baseline without these windows run `bash "$d/register.sh"`, stage
the evidence packet and run `make catalogue`.
