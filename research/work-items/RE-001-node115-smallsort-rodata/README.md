# RE-001 #3929 · Small sort tables behind two registered code windows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, rust-core dependency. Sources and comparison
inputs on the branch based on e513b96f88, including the sibling
[action router build](../RE-001-node115-action-router-rodata/build.sh).
Can one object account for a previously linked code input and an
unlinked one, and do all seven subtable bases resolve?

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7, GNU objdump
2.42. Run from the repository root. Static only.

```sh
p=research/work-items/RE-001-node115-smallsort-rodata
for i in a b; do
    bash research/work-items/RE-001-node115-action-router-rodata/build.sh "work/sort-$i"
    python3 -B "$p/sorts.py" "work/sort-$i" >"work/sort-$i.log"
    cmp "$p/offline.log" "work/sort-$i.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The Python command with `--discover --register` regenerates the two
records and shard. Only the multi build supplies these input sections.

## Evidence

The first table spans ELF VA and file offsets 0x7c9d30..0x7c9d94.
Its 23 LEAs in the 2,019-byte FDE at 0x4366350 address offsets
0, 20, 40, 60 and 80. The second occupies 0x7c9d94..0x7c9dbc,
referenced by three LEAs at offsets 102, 391 and 570 within the
601-byte FDE at 0x436b850. Its bases are 0 and 20. All ends are
exclusive. [records.json](records.json) gives all instruction bytes,
symbols and unlinked compiler input hashes. [offline.log](offline.log)
lists every local destination in order.

## Implementation and comparison

The original router search rejected the first code input under the
assumption that its nonzero operands were already placed at node VAs.
The registered source is instead the release executable body from
[the integrated node](../RE-002-node115-integrated-node-windows/README.md).
At +38 its displacement bytes are 2a8fe0ff versus b63946fc on #115.

Require all 23 compiler fields to match the release relocation positions,
types and widths. Each release addend exceeds the input addend by 44,484.
For each signed release operand d at offset p and input addend A,
d + p − A is −2,060,460. This single relative placement accounts for
every reference. No other body bytes differ. The second source from
[stable sorts](../RE-001-i3929-rust-core-p06-stable-sorts/README.md)
agrees directly, including the addends of all four relocation records.
The PC32 comparisons identify matching code layouts. They cannot identify
the concrete source type sorted in the node.

At the node layout the shared comparator obtains each base from RIP
operands and computes all 35 PC32 words from zero input sections and
compiler addends. Target cells are comparison inputs only.
[linked.bin](linked.bin) stores both sections in VA order.
Objdump checks every destination as a local instruction boundary.

## Results and limitations

Two builds agree on 140/140 bytes without data masks. Each table rejects
a four-byte shift in either direction and single-bit changes at the
first, middle and last bytes. Ignoring the references
to interior groups would be unsafe. In total 25 cells need a base
other than the section start. Using only that start leaves 19 cells without a valid local instruction target. No code, GOT, helper, unwind or gate
credit. Next inspect other integrated sort monomorphizations for
the same linked addend pattern.
