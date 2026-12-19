# RE-006 #3915 — TWAP state with an explicit E key

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Orderbook. Base def114e978 plus RE-006-twap-duration-391ac90. Static only.
Two new Rust comparisons and four replacements, no gate request.
No extra windows for shared dependencies. New work MIT.

## Observations and inference

Image VAs, half-open .eh_frame FDEs. The table gives direct incoming call
sites, child spec field, and bytes equal before placing compiler RELAs.

| Site | FDE | Spec | Raw |
| --- | --- | --- | --- |
| 0x2257b58 | 0x2d28220..0x2d28475 | 0x2e47ca0 | 524/597 |
| 0x2287258 | 0x2d28a20..0x2d28d68 | 0x2e48dc0 | 774/840 |
| 0x41ba1c8 | 0x38c8f90..0x38c933f | 0x3918d40 | 880/943 |
| 0x4185318 | 0x38c9340..0x38c96a1 | 0x39195a0 | 794/865 |
| 0x41bba48 | 0x38c96b0..0x38c9a5f | 0x391af50 | 880/943 |
| 0x4129428 | 0x38c9a60..0x38c9dc1 | 0x391a840 | 793/865 |

The first two are TwapState serializers. Compare the 590 and 833 byte
writers at 0x2d28480 and 0x2d286d0. Both longer functions load the word
at +56 into rcx at instruction +450, pass the address 0x6168cf of E in
rdx and call at +467. The next word at +64 still goes into rdx, with S
specialized in its writer. RE-002-node115-rmp-single-field previously
identified the 597-byte caller of 0x2e47250. Its 138-byte borrowed
field writer and the owned 256-byte counterpart at 0x2e47ba0 both
match here, respectively 130 and 244 bytes before placing two and
three RELAs. The latter tests the named flag at +27 and writes 0xa1
then the byte through rdx before write_uint. Count neither shared
instance as first-party code. The key and single u64 projection are
supported. Original Rust numeric type, units and market identity remain
inferences.

## Reproduce

Linux x86-64 repository root with cargo and rustc 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Use fresh work/i75tw
and work/i75/notional paths. No captured or generated program runs.
The two locked, offline builds per variant use release ThinLTO with
overflow checks, 32 named binary CGUs for state and 16 for orders.
Reuse the MIT Rust harness in RE-006-node115-orderbook-twap-writers
and the Address adapter in RE-001-node115-residual-twap-orders.
build.sh adds an independently compiled key control using the same
state layout and an alternate N key. Keeping two one-byte uses of
Notional visible avoids constant propagation of the field name. An
extra two-field record alone still produced 590 and 833 bytes.
The control gives identical object text for each state but the wrong
literal at relocation +457. Only the real E passes. No key substitution
is made in any compiled object.

```sh
p=research/work-items/RE-006-twap-state-2d28220
bash "$p/build.sh" >work/state-build.log 2>&1
python3 -B "$p/state.py" >work/state-check.log
cmp "$p/offline.log" work/state-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_orderbook_twap_writers_115 tests.test_orderbook_fde_wave4_115
```

Use --generate for windows.json, raw.bin and bodies.bin, --register
for the existing registrar and byte_windows_io, then make catalogue,
make verify catalogue-check. The new verifier uses the sibling order
check function including its full paired-build equality and controls.
Running its standalone check.py work/i75tw fails its final literal
comparison.json replay here. Relative to that saved JSON, the four
raw bodies agree and only symbol names and source CIE distances
changed. Canonicalize rustc hash suffixes, LLVM suffixes, anonymous
symbol numbers and source FDE bytes 4..7 for that metadata comparison.
Recheck both anonymous A and B definitions, all target CFI and all
operand destinations. Preserve the original packet unchanged.

## Comparison and limits

4,645 of 5,053 bytes agree before placement. All 5,053 match after
121 four-byte S - 4 - P placements, without a final code mask.
raw.bin and bodies.bin use the same offsets. The sibling duration
layout supplies the two nearby state layouts and the E literal from
0x2e47020. Use the observed spec and key writer targets in place of
the other specializations. The existing order records supply the
four order layouts. This is target-assisted. offline.log preserves
fields, raw difference offsets and helper gaps. The verifier rejects
single-byte flips throughout, length changes, misdirected fields
and wrong literals. CFI matches with PC and CIE rebasing.

The adapter used to obtain the Address call does not itself match.
The separate serializer newtype objects in those builds match the
two 219-byte bodies 0x419f260 and 0x41a0bd0 after four placements each,
including the expected tuple string and the two GOT references. Those
are witnesses only. State string and integer helpers differ in extent,
and to_hex_raw is external. No transitive behavior, global data,
vtables or full ELF closure. Next compare the adjacent TwapTracker
writers with the same dictionary of MessagePack helper destinations.
