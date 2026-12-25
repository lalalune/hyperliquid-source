# RE-009 #3910 · Archive reader cleanup calls

One offline Linux x86-64 Rust link matches **171 of the 172 immediate
references** in Storage's `EvmArchiveBlock` reader, `0x1968f20..0x196beff`.
The sole target is node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses.

[The original comparison](../RE-009-i3910-storage-reference-check/)
matched 145, and [the first linked reader](../RE-009-i3910-decode-reference/)
matched 163. This link preserves all 163 field classes and adds eight.
[delta.tsv](delta.tsv) compares the nine calls still disputed after that
first link. [history.tsv](history.tsv) covers all 27 original discrepancies.

| #115 destination | Role | Uses | Prior / new / #115 bytes | New class | Child fields matched |
| --- | --- | ---: | --- | --- | ---: |
| `0x18a49a0` | Drop an archive row | 2 | 710 / 696 / 696 | code | 20/24 |
| `0x2327e80` | Drop system transaction elements | 2 | 189 / 173 / 173 | code | 6/7 |
| `0x2327c00` | Drop receipt elements | 2 | 114 / 116 / 116 | code | 4/4 |
| `0x18a4f00` | Drop a receipt vector | 2 | 190 / 192 / 192 | code | 6/6 |
| `0x183e710` | Visit bytes as a sequence | 1 | 1,685 / 1,687 / 1,983 | other | — |

## What changed in the build

[build.sh](build.sh) stages the prior reader in a fresh workspace under
`work/`. It keeps the real dependency graph, the checked block conversion
and the previous compiler options. The probe now imports the archive crate's
`SystemTxWire` and uses `Vec<ReceiptWire>` directly. The former transparent
`Item<T>` wrapper and its manual destructor are gone. Two additional
`black_box` calls take the addresses of Rust's actual `drop_in_place`
specializations for `ReceiptWire` and `TransactionWire`. This makes both
destructors available for sharing. The probe library forbids unsafe code.
No target addresses or imported binary bytes enter the build.

The [object bytes](object.bin) equal the preceding Rust object's reader
exactly, down to the zeroes for all 172 operands. The [linked bytes](linked.bin)
come directly from the resulting Linux executable. [link.json](link.json)
records the actual symbol values, addends, GOT and PLT resolutions. Replaying
them yields every linked operand. Only 172 four-byte fields are excluded
from the instruction comparison with #115, comprising 54 PC32, 69 PLT32 and
49 GOTPCREL relocations. All other 11,567 bytes match. This compares
referents in two different layouts. The independently placed registry
candidate in [archive-decoders](../RE-009-i3910-archive-decoders/) stays
unchanged.

[unwind.json](unwind.json) records the same object's and executable's
normalized frame fields. Both agree with #115's 88-byte FDE at `0x1097698`,
32-byte CIE at `0x103d604`, and 377 parsed LSDA bytes at `0x1ae584` covering
61 call-site entries. The repository comparator compares range, CFI program,
CIE, personality, LSDA and types. It resolves the personality name and table
contents, zeroes their pointer fields and omits the link-dependent FDE
header addresses. Section alignment following the parsed LSDA is excluded.

## Remaining limits

The remaining call at `+0x670` names the Serde byte-sequence visitor.
Its linked body has 1,687 bytes against 1,983 in #115. [visitor.bin](visitor.bin) is the actual linked callee, read
at the destination of the Rust reader's call. Its raw and relocation-masked
hashes are verified against that link. [visitor.tsv](visitor.tsv) lists
the immediate call operand offsets from a complete Capstone disassembly.
The linked visitor has 18 direct calls and #115 has 20. No other visitor
object is substituted.

[profiles.tsv](profiles.tsv) reports the effects
of changing only the probe package's codegen-unit count with the same
source and dependency flags. Five and ten units each produced a 1,935-byte
visitor but lost the previously matching block-enum calls at `+0x1d5` and
`+0x81e`. The selected two-unit link keeps both.

[inlining.log](inlining.log) preserves filtered LLVM remarks from reruns
producing identical ELF hashes. For the SealedBlock element, LLVM inlined
`next_element_seed` into the two-unit visitor at cost 130 against threshold
250. With five units that cost became 265 and the helper remained separate.
The latter build retained an out-of-line receipt `visit_u8` at cost 70
against threshold 45. These observations concern the reconstructed builds.
The original compiler options remain unknown.

[records.json](records.json) includes the main window and the eleven
matching helpers among the twelve destinations historically in dispute.
It uses the unchanged `refs.windows` and `verify.check`. Those read the node
operands for comparison and the script discards their target-derived body.
The field classes are 98 code, 29 data, 26 symbol, 13 location, five table
and one other. The comparator can accept a unique code candidate or retain
its original candidate set when its deeper search cannot narrow it.

Of the eleven helpers' 107 immediate fields, 85 match. All 48 previous
successes in the seven previously matched helpers survive. The system
transaction vector at `0x18a86d0+8` gains a match to `0x2327e80`. The
archive-row destructor still differs in four map calls. The transaction
element destructor reaches a 644-byte helper where `0x23097b0` spans
637 bytes. The admission probe still models only error tag 357. These
limits leave deeper callers and callees, complete error behavior, original
crate boundaries, absolute layout and full-ELF equivalence open. This
packet adds no registry bytes and changes no gate.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) records the linked comparison,
static replay, sensitivity checks and 448 corruption controls. The linked
reference fields are also checked against both earlier inventories.
The current replay uses `08fa1849962168868d276b5c745ebff2498566e0`.
Its [frozen baseline](../RE-009-i3910-storage-integration/baseline/)
contains the same original rows used for the clean link on
`c83149fdc66867cd76b717de15f6c4956e3ac1a0`.
The isolated Linux build used the [pinned inputs](PINNED.sha256), checked
against the same checkout. The earlier reference record and its 27 discrepancies are selected by address
and pinned separately in [replay.py](replay.py).

Proof of change: The eight corrected references occur in one linked
reader, including both normal and unwind cleanup. No fields from other
builds enter the score.

Runtime logs: Static analysis only. Neither the captured node nor the
linked comparison programs ran.

Run from the repository root with the pinned #115 file. A fresh build
requires Linux x86-64, Rust 1.95.0, the vendored dependencies and pyelftools.
Replay requires the repository Python tools and Capstone.
The last command reproduces a five-unit control separately.

```sh
p=research/work-items/RE-009-i3910-decode-followup
sha256sum --quiet --check "$p/PINNED.sha256"
python3 -B "$p/replay.py"
bash "$p/build.sh"
bash "$p/build.sh" 5
```
