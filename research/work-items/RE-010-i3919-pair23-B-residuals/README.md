# RE-010-i3919-pair23-B-residuals

Exchange orchestration, issue #3919. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `979e2fa219541d989738686f494d3d5c00d0d557`.
The probes, interpreter and referenced comparison inputs were unchanged at
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. All addresses are ELF virtual
addresses. The node was read as data and never executed.

Which of the four differences in the issue can still be reproduced? What do
the two exchange copies of the MessagePack element writer emit, including
when the buffer stops growing halfway through a field?

## Observations

[comparison.log](comparison.log) compares the prior and current unlinked
Rust candidates to the full FDE at each start. The current candidates are
the [Pc field writers](../RE-002-node115-pc-field-writers/),
[signed BookFlags writer](../RE-010-node115-bookflags-signed-entry/) and
[UserState reader](../RE-001-node115-l1-ust-row/).

| VA | Length | Earlier fixed-byte differences | Current raw equal | Masked bytes | Current fixed-byte differences |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x3694d30` | 403 | 8 | 367 | 44 | 0 |
| `0x3695200` | 680 | 8 | 647 | 44 | 0 |
| `0x3699620` | 1,134 | 1 | 979 | 180 | 0 |
| `0x40630d0` | 4,250 | 8 | 3,927 | 320 | 8 |

Among these four extents only, zero are raw equal, three qualify outside
relocations and one remains unmatched. The log gives source and target
SHA-256 values, all raw offsets and every masked field as offset/kind/target.
Only 4-byte compiler PC32, PLT32 or GOTPCREL fields with addend -4 and
unplaced zeros are excluded. Capstone checks each field against a decoded
relative branch or RIP-relative operand. A GOT address is a slot, not the
implementation behind it. Omitting the first relocation or flipping the
first opcode rejects each of the three otherwise qualifying comparisons.

A fresh Linux-target build reproduced the stored 4,250-byte reader and its
80 relocation offsets, kinds and addends ([row.log](row.log)). Direct
stack operands spanning offsets 0x80 through 0x8f show eight accesses.
The two stores of zero, duplicate checks, updates and final tests all
exchange 0x80 and 0x88 in pairs. These are the presence flags identified
as C and no by the prior switch analysis. The comparison retains all
eight differences. It does not rewrite stack displacements or assert
equivalence under every possible alias.

## Exchange er writer

The chain starts with the call at `0x3699def` in `0x3699a90`. The callee
`0x37bb4f0` references `er` at `0x79d38b` and calls `0x418d3e0` from
`0x37bb637`. Its two call sites `0x418d66e` and `0x418d7f7` reach
`0x3694d30` and `0x3695200`. The first uses a pointer to a vector, the
second stores the vector directly. The named flag is at +11 and +27,
respectively. The row uses a c tag at +0 and value at +8, p at +16 and
P at +24. The observed keys are case sensitive. The type name Pc and
Rust field types come from the [stock probe](../RE-009-node115-abci-pc-stock-rmp/).
Other source types could give the same representation.

The borrowed writer calls `0x3d517e0` for each unsigned field. Its 626-byte
body differs from the 658-byte `0x25e9c70` of the other writer family. The
owned writer calls `0x3d51450`. The test interprets both implementations
and the wide integer helpers on the borrowed path. It compares outputs
with stock rmp-serde 1.3.0 and rmp 0.8.14 built from the existing locked
probe, using both owned and borrowed serializers. Success includes
omitting absent fields, retaining c = Some(0), map and compact array
order, and width transitions at 128, 256, 65536 and 2^32, up to u64::MAX.

[replay.log](replay.log) records all 79 rows and both modes, the Rust
output digest, FDE hashes, capacities, requests and serialized bytes.
Each success row represents both entries at capacities 128 and 0.
That gives 632 comparisons plus 64 owned calls at intermediate capacities.
All **696 successful calls** agreed with Rust. A separate **70 borrowed
calls** deny growth at every insufficient capacity for three selected
rows in both modes. For these the check predicts the longest complete
prefix of marker and payload writes from the successful Rust output.
The comparison covers 202,856 interpreted instructions before controls.
It visited 107/107 decoded instruction starts in the borrowed writer,
168/174 in the owned writer and 136/164 in `0x3d517e0`. Instruction
visits do not prove complete branch or input coverage. Inverting the
first map/array branch independently in each writer changes the expected
0x83 header to 0x93 and is detected.

For example, the named row (p=255, P=256, c=9) normally emits
`83a170ccffa150cd0100a16309`. With either 8 or 9 bytes available and
growth denied, both runs retain `83a170ccffa150cd`. The marker 0xcd
is present and neither byte of the 16-bit payload was appended. The
error words are `0x8000000000000000`, 1 and `0x2600000003`.
Failure to write the marker instead gives 0 in the second word.
These failure observations use the emulator and a prefix model. They
do not claim Rust allocator failure parity.

The only external models are the single-byte memcpy at dynamic slot
`0x64df508` and raw vector growth at `0x43bd550`. Successful synthetic
growth moves the buffer and preserves its previous contents. Failure
returns an error to the writer. The reserve helper `0x43bd910` runs in
the interpreter. The six unvisited instructions of the owned writer
include the error path. No host allocation failure is induced.

## Reproduce

From the repository root on macOS arm64 with Python 3.12.14, Capstone
5.0.7, pyelftools 0.33, rustc 1.95.0 (59807616e), LLVM 22.1.2 and
Cargo 1.95.0. The cross target is x86_64-unknown-linux-gnu.
The row build uses ThinLTO, release overflow checks, 16 codegen units,
v0 symbols and a no-op linker. The independent native example is
a debug build for behavior only. Use a fresh scratch directory.
The build copies the existing manifests and lockfiles into scratch.
The only executed Rust program is the newly compiled host example.

```sh
set -eu
p=research/work-items/RE-010-i3919-pair23-B-residuals
d=$(mktemp -d work/pc3919.XXXXXX)
python3 -B "$p/compare.py" > "$d/comparison.log"
python3 -B "$p/row.py" "$d/reader" > "$d/row.log"
bash "$p/pc-build.sh" "$d/stock"
python3 -B "$p/replay.py" "$d/stock/target/debug/examples/pc" > "$d/replay.log"
for f in comparison row replay; do cmp "$p/$f.log" "$d/$f.log"; done
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The row check can also reuse a completed build via `row.py DIR --existing`.
The comparison scripts require assertions enabled. Source inventory,
reader time parser, allocator internals, parent sequence, complete
operation paths and whole-link identity remain open. No counter, gate
or registry change. Next compare an independent compiled form of the
626-byte borrowed unsigned writer, keeping the allocation failure prefixes
as regression cases.
