# RE-009 #3923 · ExchangeMisc.i and the OrderTypeWire trigger

The two 701-byte MessagePack writers reached by the ABCI field named
`i` agree with a compiled `serialize_some` over a copied `(u64, bool)`.
The 644-byte trigger writer also agrees, including new comparisons of
its direct helpers. This is static evidence for Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 7f21f18d2f. Registry checked at 989d665b6b. All
addresses below are ELF virtual addresses. No captured program ran.

## Observations

| Parent call site | Complete target FDE interval | Raw equal | Equal outside object RELA | Fields | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x2ce82ab | [0x226a6d0, 0x226a98d) | 661/701 | 653/653 | 12 | 36 |
| 0x3d2fe4b | [0x4199910, 0x4199bcd) | 657/701 | 653/653 | 12 | 36 |
| 0x4497c88 | [0x4215940, 0x4215bc4) | 566/644 | 564/564 | 20 | 19 |

The two `msc` writers call the `i` adapters at 0x2ce9bb1 and 0x3d2f3d4,
passing the value at +0xa0. These 316-byte adapters at 0x2ce8220
and 0x3d2fdc0 write key byte 0x69 from 0x60cb0e and 0x7b9dad in named
mode. They compare byte +8 with 2, append 0xc0 for the absent value,
and tail-jump for a present value. Earlier parent probes needed only a
niche at +8. Both child bodies load the word at +0 and the byte at +8,
request a tuple of length two, and pass the first element by value to
0x2297b60 or 0x41d2670. Those 316-byte callees agree with a compiled
unsigned 64-bit element writer. Their fallback and value paths both
reach the same unsigned writer used by the child's buffered-byte loop.
The second element sets the low bit of 0xc2 from the flag. This supports
the independent reader model for `ExchangeMisc.i` in
[RE-008](../RE-008-fam-a-order-decoders/state/l/src/misc.rs).

The [OrderTypeWire writer](../RE-010-i3912-ordertype-rmp/) calls
0x4215940 after referring to `trigger` at 0x7d0f35. Its child refers to
`isMarket`, `triggerPx`, `tpsl`, `sl` and `tp`. All five derived Rust
literals match separately. Its first call takes the quantity at +0 to
0x41c57f0. The model retains the [RE-004 wire quantity conversion](../RE-004-node115-wire-qty-decimal-string/)
with conversion to i64, scale eight and decimal normalization. That
915-byte helper from the same build equals the archived compiler body
and agrees outside its own relocation fields. All seven distinct
direct Rust helpers agree outside their fields in this trigger build.

## Implementation and controls

The MIT [pair probe](i.rs) uses a two-field view that serializes a
copied pair. A second tuple writer and different reserve users affect
the inlining and specialization of shared helpers. Removing the second
writer yields 170 bytes. [trigger.rs](trigger.rs) adapts
[RE-005](../RE-005-i3912-trigger-writers/) using its propagated unit
variants. Making the borrowed fallible writer visible in a temporary
copy of rmp-serde permits naming the exact specialization. The trigger
build spells the named-config guard as a comparison of a converted
bool with one. The ordinary guard leaves two different fixed bytes
at +282 and +283. The trigger body also equals the 644-byte compiler
slice recorded by RE-005. Historical type names, crates and build
settings remain unknown.

[census.json](census.json) records the raw differences, compiler and
target frames, sites, resolved destinations, helper sizes and controls.
[bodies.bin](bodies.bin) contains the unplaced STT_FUNC bytes once per
distinct source, at offsets 0 and 701. Only the four bytes of each actual
compiler PC32, PLT32 or GOTPCREL field are excluded. Each has addend -4.
Replay checks every external call and RIP-relative operand, including
the deallocation GOT slot at 0x64df4a0 and the PLT import at 0x63f0a50.
The resulting placements reproduce every byte, conditional on the
observed bindings. The checked FDE ranges, CIE, call-frame instructions,
personality and exception tables agree. The trigger object has four
extra trailing DW_CFA_nop bytes. Each of the 2,046 target bytes is
changed individually. Every change breaks either the fixed-byte
comparison or the destination check.

Only the two `i` addresses agree among 65 equal-size FDEs. They are
registered under `abci` as `vendored-crates` dependency windows. Of 76
equal-size FDEs the trigger has three matches at 0x2763760, 0x4215940
and 0x518e0e0. All are already registered. Only 0x4215940 is rebound
here. None receives additional credit.

## Reproduce

Run from the repository root on Linux x86-64. [run.sh](run.sh) uses
rustc 1.95.0, Cargo offline lockfiles, serde 1.0.229, rmp 0.8.14,
rmp-serde 1.3.0, rust_decimal 1.36.0 and tikv-jemallocator 0.6.0.
[build.sh](build.sh) records ThinLTO, opt-level 3, overflow checks,
16 pair units and eight trigger units. [offline.log](offline.log) was
reproduced with Python 3.12.3 and Capstone 5.0.7. Each replay builds
the probes twice in fresh directories and checks two alternate builds.
The only binaries executed by the evidence procedure are independent
Rust tests covering the unsigned widths, nil, false, true, both variant
tags, decimal limits and the failing conversion above i64::MAX.
Rust module hash suffixes may vary between directories. Replay permits
renumbering only those suffixes, retaining their equality classes.

```sh
p=research/work-items/RE-009-node115-abci-optional-fields
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
bash "$p/run.sh" >work/optional-fields.log
diff -u "$p/offline.log" work/optional-fields.log
python3 -B -m unittest discover -s tests -p test_abci_optional_fields_115.py -v
```

## Limits

For each pair instance, five of seven distinct direct Rust helper
bodies agree outside their fields. Local `Tuple::end` is 504 versus
489 bytes. Local `write_uint` is 1,966 versus 658 and 626. The role at
0x3d517e0 has additional incoming evidence in
[RE-002](../RE-002-node115-rmp-serializer-link/). Transitive helper
placement, allocator implementation, runtime behavior on authenticated
state, full linkage and whole-node identity remain open. No gate change.
Which writer mix reproduces the 626-byte `write_uint` at 0x3d517e0?
