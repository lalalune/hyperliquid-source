# RE-009 #3923 · Exchange vpv map and version writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Upper ABCI partition. The [withdrawal record](../RE-009-i3923-abci-l1map-serializers-wave2/rule-h-dups.json)
leaves the 56-byte row at `0x56762d0` open. This build instantiates the field
with an address key and a typed two-field value. It also recovers the
value writers independently in the same Rust build.

## Observations

The Exchange FDEs at `0x5480950` and `0x5481900` reach `0x5675850`
via calls at `0x5481645` and `0x54825f5`. Its call at `0x5675c5d`
selects the field. The latter conditionally writes three bytes from
`0x92928a` (vpv) via `0x57cf860`, constructs the tree or ring iterator
and calls `0x52845b0`. The two tuple paths reach address writers at
`0x531fe80` and `0x5320910`, then value writers at `0x55e7ed0`
and `0x55e83b0` via `0x528495a` and `0x5284af3`.

Both value paths write two elements in order. The direct writer references
`version` at `0x92a5c4` and `time` at `0x459e8c`. The buffered one
emits the same keys inline. If byte +12 equals one, the input at +13
is a 20-byte value rendered into a 42-byte buffer with the fifth argument
clear. Otherwise the writer emits nil (0xc0) in that position. The
time element uses the start of the row and the literal `Time` at
`0x459f78`. It follows the [quorum timestamp paths](../RE-009-node115-abci-high-quorum-time/README.md)
through `0x52fd6d0` and `0x52f9680` respectively.

## Comparison

| Native FDE, end exclusive | Rust function | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x56762d0..0x56763ee | versions | 276/286 | 274/274 |
| 0x55e7ed0..0x55e80e9 | VersionTime direct | 496/537 | 489/489 |
| 0x55e83b0..0x55e860b | VersionTime buffered | 572/603 | 563/563 |
| Total | Three relocation-qualified functions | 1,344/1,426 | 1,326/1,326 |

[records.json](records.json) retains the original byte differences, FDEs,
compiled function symbols, addends and both destinations for the 25 fields.
[bodies.bin](bodies.bin) contains the three unchanged linked Rust functions.
Five PC32 displacements resolve to verified literal contents. Eighteen
PLT32 calls resolve to the two length encoders, string writers, sequence,
timestamp adapters and allocation helpers. The verifier checks the sequence
via the compiled pair closure and both compiled value functions. It also checks
the header markers, the distinct timestamp-to-string paths and buffer growth.

Both remaining fields use GOTPCREL. At +0xbf and +0xbb the indirect calls
decode to the same native slot `0x64e4d08`. Its R_X86_64_RELATIVE entry
has symbol zero and points at `0x2eabb50`, the [previously identified formatter](../RE-009-node115-rmp-pmi-slot-compare/README.md).
Only the slot and the upper callers are examined here. In the probe, the
two calls resolve through the same dynamic relocation to the independently
authored [hex formatter](probe/hex_display/src/lib.rs). The resolved address
must equal the symbol on the emitted static relocation. The verifier checks
the width arguments on both images. It rejects 2,852 individual byte changes
and 50 substituted call, literal or GOT displacements that survive masking.
The offline tests also change the recorded pointees while leaving the slots intact.

## Limits and replay

Address, Option, version semantics and chrono::NaiveDateTime are inferences.
The name vpv is left unexpanded. An initial inline hex loop gave the correct
outer field but 601- and 564-byte value writers. Moving formatting to a
separate crate restored the observed indirect call boundary. Helper bodies,
including the 1,082-byte compiled sequence versus 2,320 native bytes, receive
no credit. The remaining questions include how the native loop inlines
tuple encoding and whether all timestamp renderings agree. Data placement,
unwind identity and ABCI closure remain open. No gate change.

Use Rust 1.95.0 (59807616e), Cargo, a C toolchain for jemalloc, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. The probe uses edition 2021, checked
overflow, optimization level 3, ThinLTO, 16 codegen units and tikv-jemallocator
0.6.0. The [log](offline.log) covers two fresh offline builds with separate
Cargo homes, path remapping and --emit-relocs. Only reconstructed tests execute.

```sh
p=research/work-items/RE-009-node115-abci-high-exchange-versions
python3 -B "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/test-versions" cargo test --offline --locked --manifest-path "$p/probe/Cargo.toml"
python3 -m unittest -v tests.test_abci_high_exchange_versions_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
