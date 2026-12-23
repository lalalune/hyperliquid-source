# RE-002 · Five Alloy hash methods with ThinLTO imports

The Linux x86-64 node #115 ELF at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All **6,939 linked bytes match** across the five complete FDEs in the
[imports experiment](../RE-002-node115-tokio-alloy-imports/README.md).
This resolves the 643 raw mismatches remaining there and in the registered
windows at `23dcddd9790a7cdbdf0b8de3fc1bec89d0b1d6bf`. The five prior
placements remain available in their evidence chains.

| Node start | Method | Compiler bytes equal | Linked bytes equal | BufMut table |
| --- | --- | ---: | ---: | --- |
| 0x172e280 | TxEip7702 tx_hash | 1,253 | 1,389 | 0x640dbd8 |
| 0x2987e90 | TxEip4844 tx_hash_with_type | 1,246 | 1,386 | 0x6443500 |
| 0x29890a0 | TxEip7702 tx_hash | 1,249 | 1,389 | 0x6443500 |
| 0x59fad40 | TxEip4844 tx_hash_with_type | 1,272 | 1,386 | 0x64b7ae0 |
| 0x59fb2b0 | TxEip7702 tx_hash | 1,276 | 1,389 | 0x64b7ae0 |

## Evidence

* [check.py](check.py) uses the original pinned compiler bodies and
  object metadata for alloy-consensus 2.1.1 with Rust 1.95.0 ThinLTO
  import limit 200. The saved bytes 1.11.1 and 1.12.1 build metadata
  independently confirm the same code hashes, field offsets, widths,
  relocation classes and addends. The shorter 1.12.2 and default-limit
  controls fail the length check. This replay reuses those build records.
  It does not rebuild the crates. The original packet provides full
  compiler reproduction instructions.
* The checker excludes all 180 fields when selecting candidates twice,
  using fills 00 and ff. It never loads the old operand observations.
  It finds 14 possible Vec BufMut tables from dynamic references,
  24-byte size, 8-byte alignment, all 45 referenced FDE lengths and
  the equal slots at 72 and 80. The first matching drop FDE above each
  text start selects a table. Two direct method references use slots 56
  and 72. Each selected method and drop is checked against its
  [anchor](anchors.json). The three groups determine the corresponding
  reserve helpers. The EIP-specific field encoders and length helpers
  are consistent with the [encoder placements](../RE-002-node115-tokio-alloy-trie-encoders/README.md).
* The transaction and RLP locations use the first matching filename,
  line and column after the selected table. The state.rs descriptor is
  unique. Other bindings use ELF dynamic slots, the unwind PLT and
  previously identified helper FDEs. GNU as preserves original compiler
  fields in the projection. Rust-lld 22.1.2 resolves 50 PC32, 35 PLT32
  and 95 GOTPCREL fields in the assigned layout. No observed node text
  is linker input.
* [Primary results](links.json) and [alternate results](alternate-links.json)
  retain all symbols except terminal LLVM numeric suffixes, along with
  hashes and exact comparisons. Each replay rejects 80 changed binding
  choices including switched transaction helpers and rotated table
  groups, all 180 displaced fields, both one-byte shifts per FDE and
  6,939 individual byte flips. See the [offline log](offline.log).

The layout rules are hypotheses informed by the earlier observations.
These matches do not establish the original Cargo graph, exact bytes
release, caller trait or complete equivalence of the referenced helper
bodies, vtables or whole binary. No node, probe or linked image ran.

## Replay

From the repository root use Python with assertions, pyelftools and
Capstone, Rust 1.95.0 and GNU as. The pinned roots checker supplies
the ELF readers and projection linker.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-imports
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-imports.XXXXXXXX")
python3 -B "$p/check.py" "$out/first"
python3 -B "$p/check.py" "$out/second" --bytes-version 1.12.1
cmp "$out/first/placed/normal" "$out/second/placed/normal"
```
