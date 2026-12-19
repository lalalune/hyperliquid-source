# RE-009 #3923 · Flattening begin-block request batches

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9cff7675d4. How do both ABCI apply paths gather the 112-byte
rows before placement? Two exchange rust-alloc dependencies, one
collector shape. No change to acceptance gates.

## Observed

Exclusive ELF bounds. [census.json](census.json) records the full
FDEs, xrefs, field offsets, symbols and bindings, unwind records and
raw differences. The [key projection](../RE-009-abci-begin-keys/README.md)
establishes the exchange begin-block callers.

| Apply | Wrapper | Begin block | Call | Collector FDE | Both next calls |
|---|---|---|---|---|---|
|0x5a04e40|0x5483850|0x54b66b0|0x54bb75f|0x5b8ec40..0x5b8f0d4|0x5acf840|
|0x5a06600|0x5483f50|0x54a9c70|0x54aeeef|0x5b95470..0x5b95904|0x5ace710|

At +0x1f each collector requests one row. Tag 2 at +0x24 yields
the empty vector (0, 8, 0). Three optional allocations are released
with element widths 8, 112 and 112. The two inner iterators start at
+64 and +96 of the input state. Their remaining lengths are computed
from end minus cursor divided by 112. The initial allocation on the
nonempty path is max(4, 1 + sum of those lengths). The collector checks
the sum against 0x124924924924923 before scaling. It copies the first
row, moves the 128-byte state and advances again at +0x2cd. Reserve
is called at +0x3a2. Both exceptional exits release iterator state
and resume unwinding.

The first next routine reaches 0x5a16040 and 0x593a7a0. The second
reaches 0x5a15290 and 0x593b2f0. These destinations distinguish
the paths even though both collectors use the same allocation logic.

## Reconstruction and limits

[collect.rs](collect.rs) models a FlatMap from owned word indices
to owned vectors with a four-word capture. The row starts with a
two-variant flag. Its remaining bytes model storage, with the same
stride as the [guarded row requests](../RE-007-node115-row-requests/README.md).
The collector cannot identify the capture types, row semantics or
contents of the batches. The callback is an opaque Rust ABI declaration.
Consequently next is 637 bytes here and 1267 bytes on each target.
Those mismatches, transitive callees, link layout and execution remain open.

Both complete STT_FUNC comparisons give 1119/1172 raw and 1108/1108
outside sixteen four-byte PLT32 or GOTPCREL fields with addend -4.
The equal-length sweep finds exactly this pair. One unplaced body is
stored once. The two FDEs have different next displacements. Each
placement checks every destination, three RELATIVE slots, and the
_Unwind_Resume import. CFA and LSDA agree after personality binding.
There is no vtable. The same build qualifies the
[reserve helper](../RE-002-node115-sort-reverse-link/README.md)
at 0x5963a10 and [iterator drop](../RE-001-node115-upper-l1map-drop-variants/tail-bindings/owned-storage/README.md)
at 0x5b1b7f0. Both already have credit. A non-LTO rlib gave 1255 bytes.

Two builds must agree. A one-bit change at every position fails
placement, with masking accepting only field mutations. Switching either
next destination also passes masking and fails placement. A third flag
variant fails comparison at unchanged size. Widening the row by eight
bytes gives 1204 bytes and fails comparison.

## Replay

Linux x86-64, Python 3.12 with repository dependencies. Rust 1.95.0
edition 2024, opt-level 3, overflow checks on, PIE, four codegen units,
staticlib with ThinLTO and saved objects. Uses the locked offline
[row-lists](../RE-009-abci-row-lists/verify.py) build. No code execution
of the probe or captured artifact.

```sh
d=research/work-items/RE-009-abci-begin-requests
rustfmt +1.95.0 --edition 2024 --check "$d/collect.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/fm73fresh.log
cmp "$d/offline.log" work/fm73fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5b8ec40 --stop-address=0x5b8f0d4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b95470 --stop-address=0x5b95904 artifacts/node/115/hl-node
```

On a baseline without these entries run `bash "$d/register.sh"`, stage
the packet and run `make catalogue`.
