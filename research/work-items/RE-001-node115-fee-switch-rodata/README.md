# RE-001 #3929 · Fee state reader switches in node #115

Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane at 46381636e5, replayed on f76d25817e. Which of the fee readers can share a
compiled switch layout, and what changes at each placement?

## Evidence

The three MessagePack outer records each use a 2,508-byte input with
bases at offsets 0, 900, 972, 1872, 2052, 2124, 2304 and 2484. The
[paired reader](../RE-004-fees-user-pair/) calls 0x19bdf20, whose
instruction at +148 (`48 8d 0d 31 4e b4 fe`) selects 0x502dec. This
reader and 0x4b34790 have the same 8,991-byte compiler input. Adding
47,929,148 to each signed word places the first table at 0x8c3f20
for the second reader. Both reach 69 distinct local offsets.

The [shorter reader](../RE-004-fees-user-outer/) at 0x329f6a0 has
8,347 bytes. Its table at 0x712da8 differs at **602 of 627 destinations**
even after removing code and table placement. For example the second
words at 0x502df0 and 0x712dac are `ae d2 4b 01` and `7b e8 b8 02`.
They reach 0x19c009a and 0x32a1623, respectively +8570 and +8067
within the functions. The third base is referenced at +2284 in the
long body and +812 in the short one.

| Inferred consumer | .rodata VAs in corresponding order | Function VAs | Bytes each |
| --- | --- | --- | ---: |
| Outer UserState | 0x502dec, 0x8c3f20, 0x712da8 | 0x19bdf20, 0x4b34790, 0x329f6a0 | 2508 |
| Nested UserFeeState | 0x53c394, 0x66a718, 0x86d140 | 0x1a75ac0, 0x30673b0, 0x4a06570 | 2120 |
| FeeTrial | 0x51259c, 0x6d79ec, 0x80b1e4 | 0x19f23f0, 0x31d8560, 0x48c18d0 | 1888 |
| Tuple reader | 0x584494, 0x89c228 | 0x1b6e480, 0x4aae500 | 972 |
| Tuple result drop | 0x4ad7d0, 0x7f364c | 0x1882570, 0x4856fc0 | 28 |
| FeeTracker | 0x895194 | 0x4a95b10 | 1916 |
| JSON UserState | 0x5d1140 | 0x1ef6e90 | 360 |
| Chrono parse_internal | 0x46b188 | 0x1620be0 | 204 |
| Core OnceCell | 0x947338 | 0x5c6a1a0 | 264 |
| Std backtrace context | 0x9481b4 | 0x5c90b47 | 32 |

The last three are foundation dependencies emitted by the same build.
The others are fees dependencies. These are static ELF VAs. Data VAs
equal file offsets here. [Records](records.json) preserve symbols, extents,
input hashes and every reference as instruction offset, subtable offset
and raw instruction hex. [Comparison bytes](linked.bin) follow VA order.

## Comparison and controls

[Replay](fees.py) checks all 18 registered compiler body hashes and
160 reference fields, including the [prior sysroot records](../RE-002-node115-sysroot-imports-link/previous.json)
for two linked windows. It checks each group sharing a compiler hash
for equal local destinations and the predicted nonzero change in every
word. This leaves external callees and their type arguments unresolved.

The [comparator](../RE-001-node115-decoder-switch-rodata/tables.py)
checks whole registered FDE and post-ThinLTO symbol extents. It ignores
only zero four-byte code operands of relocation kinds 2, 4, 9, 41 and 42.
Every PC32 LEA must imply the same aligned start for its input section.
Each zero data word has a local PC32 relocation. Compute consumer VA plus
symbol offset plus addend minus cell VA. Add the signed result to the
current subtable base in data order. Capstone and GNU objdump check the
destination. Using the section base throughout would change 3,265 targets.
Both four-byte shifts and individual first, middle and last byte bit flips
fail for every input. All 6,081 words match without masks. See the
[offline log](offline.log). The 24,324 disjoint data bytes include 500
foundation bytes. No code, unwind, independent placement or gate claim.

## Reproduce

From repository root with cached dependencies, Linux x86-64, rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and GNU binutils
2.42. [Build](build.sh) uses the pair model at four codegen units and
the explicit UserState expectation at sixteen, plus one run of the
[tracker harness](../RE-001-node115-l1-fee-tracker/build.sh) per fresh
directory. The latter updates the scratch lock offline for the vendored
dependencies before its locked build. Release ThinLTO with overflow
checks and v0 symbols. No captured binary is executed.

```sh
p=research/work-items/RE-001-node115-fee-switch-rodata
for out in work/fee-switch-a work/fee-switch-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/fees.py" "$out" > "$out/replay"
    cmp "$p/offline.log" "$out/replay"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

A second fresh scratch path reproduced the linked data hash
`13116bc3334d1f014f82973b3199bdab90732fe4acd5503b3fbe19b956ef75f4`
but failed report equality. The Cargo build of the two tracker consumers
changed the v0 crate disambiguator of `alt_state_decode` (for example
`CsgIzW3DzYr49_` versus `Cs5OXcK9uAvkI_`). For those two names only,
the report stores GNU `c++filt -i -s rust` output. This leaves the type,
compiler body hashes, addresses, references and every compared byte checked.
Two clean builds now have identical reports and comparison bytes.

Initial registration used `--discover --register` then `make catalogue`.
The 16-unit pair build without the explicit expectation contributed no
additional sections in the probe. Next check the alternate vote tracker
readers for the same distinction between layout and local destinations.
