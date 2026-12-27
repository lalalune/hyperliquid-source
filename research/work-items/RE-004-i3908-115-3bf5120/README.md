# RE-004 #3908 • Genesis balance lookup in tree form

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Assets issue, probable
risk ownership per [inventory](../RE-001-node115-assets-binary-inventory/inventory.tsv)
(R4, SpotClearinghouse in RSI, callers 0x2c52480, 0x55c2510, 0x55c2db0).
No attribution change.

[Earlier replay](../RE-004-i3908-spot-genesis/README.md) excludes top-level tree
maps. prior.log preserves its offline.log lines 1–8 (full original SHA-256
`8cc635e3a2e8b6b86df8f94af94e9e1e391b1184687be18d5009ac4769affe40`,
622 cases, not rerun). [Total](../RE-007-node115-genesis-total/README.md)
already identified the 88-byte value in a different function. Here two
independent std lookups reproduce the instruction sequences and branch
decisions inside the still-open caller.

## Reproduce

From repository root with rustc 1.95.0 on PATH and x86_64-unknown-linux-gnu
std installed. Recorded on Darwin arm64, Python 3.12.14, Capstone 5.0.7,
pyelftools 0.33. No linking, Cargo, target execution or probe execution.

```sh
p=research/work-items/RE-004-i3908-115-3bf5120
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$p/replay.py" | diff -u "$p/offline.log" -
```

Replay builds twice in temporary storage using
`rustc --crate-type lib -O --target x86_64-unknown-linux-gnu --emit=obj probe.rs -o <temporary-object>`.
offline.log includes both original and compiled instruction bytes. Addresses
are ELF VAs for node, function-relative offsets for Rust. FDE 0x12425dc
covers [0x3bf5120,0x3bf5fb3). The log binds the body and both identical builds.

## Observed

* State +0x4f0 takes the tree path only on signed NEG overflow (bit 63 alone).
  Root +0x4f8, height +0x500. Null root and exhausted height both go to
  0x3bf51b9 with length 33 and pointer 0x7baf5c ("missing token genesis information").
* Outer [0x3bf5391,0x3bf53f3) plus [0x3bf544d,0x3bf5454) agrees with
  lookup [0xe,0x7a) on 25/25 non-padding instructions. Count is u16 at
  node +0x42a. RCX starts at -1, so key i is +8+8i. SETA/SBB produces
  1 for greater, 0 equal, 255 less. RSI decreases by 88 per comparison,
  including equality. The hit pointer is therefore +96+88i. Less descends
  at +0x430+8i, exhaustion at +0x430+8*count, each after checking height.
* After the staged-total check the selected value's first word selects tree
  on the same sentinel. Root and height are +8 and +16. Inner
  [0x3bf556e,0x3bf5611) agrees with balance [0x2c,0xc5) on 36/36.
  Count +0x13e, keys +96+20i, child +0x140+8i. Target GLOB_DAT 0x64dfb50
  resolves to memcmp, also the probe GOTPCREL symbol. The target compares
  twenty 0xff bytes at 0x7baea9. R13 advances by eight before equality
  exits, selecting +8+8i. Miss at 0x3bf5656 allows the disabled case and
  otherwise supplies zero. Hit at 0x3bf5673 loads the amount and rejects
  nonzero when disabled.

## Inference and limits

The loops support BTreeMap with unsigned 64-bit token keys and opaque
88-byte values, then 20-byte address keys and u64 amounts. The probe
models size and alignment only. Its key argument stands for the fixed
Hyperliquidity key. Field types and original source spelling remain open.

The comparison drops NOPs, renames registers via OUTER and INNER, maps three
stack slots (0, 8, 16 to 0x138, 0x148, 0x150), labels branch destinations
by instruction index or exit, and compares both successors of the inverted
equality split. Context lines document entry and exit bindings separately.
Six single-bit changes to in-memory copies fail comparison. During development
a control at 0x3bf55fb changed the displacement and caused an unknown label.
The retained control at 0x3bf55fa changes the condition. An initial no_mangle
attribute failed forbid(unsafe_code) and was removed.

No raw byte equality, registered window or gate credit. The loops differ in
extent and register allocation. Ring paths, intervening calls, full function
ABI, linked data, unwind equivalence and whole ELF remain outside comparison.
Next compare the ring lookup and its index wrap against the same hit pointers.

The assets inventory lists probable risk at row 2353, while the risk inventory
assigns this function to assets by source location at row 569.
The two lookup comparisons do not resolve that disagreement.
