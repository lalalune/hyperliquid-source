# RE-009 #3910 · Linking the checkpoint Rayon calls

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This experiment covers the nine existing `storage` / `vendored-crates`
windows below. The baseline is `1a44c5446b56342ae2f52e78b93bf332fdf78dd0`
with the [checkpoint scanner packet](../RE-009-i3910-checkpoint-placement/README.md).
[Input digests](inputs.sha256) pin the specific models, dependencies and
witnesses used. Addresses are ELF virtual addresses and ends are exclusive.

## Result

With all nine code windows and all seven scan/fold windows withheld,
105 of 108 compiler operands can be placed. Six bodies compare exactly.
The remaining three each retain one four-byte PLT32 mask. [placed.bin](placed.bin)
contains only the predicted bytes, with those three fields still zero.
[records.json](records.json) lists each field, original and placed differences,
body hashes, independent references and conditional checks.

| Body and observed lane | Start | Bytes | Raw equal | Placed equal | Placed fields | Deferred field VA |
|---|---|---:|---:|---:|---:|---|
| Extend account | 0x3d9c4c0 | 769 | 714 | 766 | 14/15 | 0x3d9c56c |
| Extend contract | 0x3d9d480 | 769 | 714 | 766 | 14/15 | 0x3d9d52c |
| Extend slot | 0x3d9da90 | 769 | 714 | 766 | 14/15 | 0x3d9db3c |
| Bridge account | 0x3ebe630 | 790 | 735 | 790 | 14/14 | |
| Bridge slot | 0x3ebe950 | 790 | 735 | 790 | 14/14 | |
| Bridge contract | 0x3ec15a0 | 790 | 735 | 790 | 14/14 | |
| Consume slot | 0x43d7470 | 688 | 660 | 688 | 7/7 | |
| Consume contract | 0x43d7720 | 656 | 628 | 656 | 7/7 | |
| Consume account | 0x43d79b0 | 656 | 628 | 656 | 7/7 | |
| **Total** | | **6,677** | **6,263** | **6,668** | **105/108** | **12 bytes masked** |

All 6,665 unmasked bytes agree. Three bytes agree by coincidence inside
the zero fields. The isolated [registry comparison](registry.log) adds
405 raw-equal bytes and removes 420 masked bytes from these existing
dependency windows. It adds no first-party bytes and changes no gate.

## How the predictions were made

1. [rebuild.sh](rebuild.sh) builds the unchanged [dispatcher and bridge
   model](../RE-009-i3910-checkpoint-rayon/README.md) and
   [consumer model](../RE-009-i3910-checkpoint-consumers/README.md).
   The three buffered layouts have strides 88, 96 and 40 for slot,
   account and contract respectively. Summary values have stride 2,064.
   The public dependencies include Rayon 1.10.0, rayon-core 1.12.1 and
   BLAKE3 1.7.0. The models and prior dependency notices retain their
   original terms. The directory remap for Rayon comes from a separate
   split Location in the target. Both Location records, their full paths
   and the nine-byte split literal agree.
2. [capture.py](capture.py) reads complete STT_FUNC sections, RELA,
   LSDA, CIE and frame programs from the objects without opening the
   target. [compiler.json](compiler.json) retains the unplaced bytes.
   It strips local ThinLTO module suffixes and describes anonymous
   constants by their data. Two independent builds agreed exactly.
   A relocated build failed the original strict JSON comparison. Its 34
   changed occurrences were 16 final legacy Rust symbol hashes.
   Replay accepts a one-to-one relabeling of these suffixes, preserving
   the symbol stems and all alias relationships. Every other value must
   be identical. See [compiler.log](compiler.log), [relocated.log](relocated.log)
   and the [original failing comparison](build-relocated.log).
3. [place.py](place.py) authenticates the entire file, then uses only
   the ELF section table and `.eh_frame_hdr` index to replace all 16
   text spans through the next indexed start and all 16 FDE spans
   through the next frame address with traps. It guards those ranges
   against reads before parsing the other frame headers. The input
   start set is fixed. This experiment does not discover functions.
4. Each complete bridge or consumer LSDA section has one occurrence in
   `.gcc_except_table`. The common dispatcher table has three. The
   47,989 disjoint indexed FDEs using the same Rust CIE all point to
   strictly increasing LSDA addresses in frame order. Assuming that order
   extends through the omitted entries, the six distinct templates
   identify their roles. Nearest outside pointers bracket every selection.
   The compiler frame programs, indexed addresses, LSDA locations and
   shared CIE reconstruct [984 FDE bytes](unwind.bin) exactly. Only the
   account dispatcher object has four trailing DW_CFA_nop bytes removed.
   The 312 LSDA bytes are inputs to this step. No exception-data coverage
   is claimed here.
5. Two [other Rayon scans](../RE-001-node115-parallel-row-scans/README.md)
   at 0x3d9c150 and 0x3ebda40 identify common runtime calls, imports,
   panic data and the shared reserve function. The compiler masks
   admit 35 reserve copies. Only 0x43bd910 shares 0x43bd550 with the
   unique summary grow function at 0x43bd320. Its unique GOT slot is
   0x64e8c78. The three encoders, expansion and list completion and
   release bodies are individually unique under their compiler masks.
   This assumes that these specializations reuse the sibling bindings.
6. For each registry callback the search starts with the unplaced
   [215-byte worker](../RE-002-i3929-tokio-rayon-vtable-census/README.md)
   and [1,273-byte join](../RE-002-node115-rayon-bridge-jobs/README.md)
   prototypes. The worker comparison includes its documented GOTTPOFF
   relaxation. Nine worker and three join candidates survive. The
   worker field at +0x53 points to the join whose +0x1ea field points
   back to the bridge. Two job callbacks independently agree on each
   bridge. This selects 0x3b91300, 0x3b918a0 and 0x3b91bd0 for account,
   slot and contract without reading any bridge caller operand or
   importing a previous worker assignment.
7. Each field is four-byte PC32, PLT32 or GOTPCREL with addend −4.
   The script computes destination minus field address minus four.
   [audit.py](audit.py) freezes the resulting text, frame bytes and six
   dispatcher alternatives before opening any of the withheld fields.
   It then compares the complete code to the original two packets,
   verifies the indexed FDE extents with the repository parser, and
   decodes every external call and RIP-relative operand using Capstone.

## Why three masks remain

The dispatchers have identical unplaced code and matching exception tables.
Outside the excluded group, a byte sweep finds no E8/E9 or RIP-relative
LEA reference to any dispatcher, no matching dynamic symbol or RELATIVE
addend, and no static symbol table. These checks cover only the listed
forms. Under the assumption of one dispatcher per bridge, six orders
remain possible. They preserve 2,301 of 2,307 dispatcher bytes, including
parts of the three unresolved fields. The mask always covers the whole
four-byte operand at +0xac, following the call opcode at +0xab.

Two separate conditional experiments agree on account, contract, slot in
increasing dispatcher address order. One reads the two real full and
tail call operands per scanner and one real call operand per fold,
using the [separate unlinked scanner object](../RE-009-i3910-checkpoint-placement/object.json)
to determine their offsets. The scanner starts come from the external
constructor calls and their one-million thresholds. No placed scanner
or fold results are used. The other experiment reads only the first
two dispatcher operands by address. Any single site leaves two orders.
Any pair fixes the third under injectivity. Comparing all six predictions
to the original gives 6, 4, 4, 0, 6 and 4 unequal bytes. Neither
experiment changes the strict predictions or the registry masks.

## Growth and negative controls

The 24-CGU baseline reproduces each bridge but emits a 38-byte grow_one,
a 227-byte worker and consumers of 859, 837 and 314 bytes. Its
dispatchers have 718 bytes. Those results remain in the compiler capture.
The dispatcher, bridge and consumer matches use 12, 24 and 16 CGUs
respectively. They do not demonstrate one common build.

[growth.sh](growth.sh) and [growth.py](growth.py) follow the actual
bridge relocation to its record-crate symbol and from there to
finish_grow in the same static archive. A single record CGU with
internal [layout controls](../RE-009-i3910-checkpoint-grow/README.md)
produces an 87/198-byte pair. Retaining the public u16 and over-aligned
users produces 99/349. Adding the [reallocation ABI](../RE-009-node115-abci-history-promote/growth.rs)
produces the expected 99/233 pair in all three archives while preserving
each 790-byte bridge. Both other growth specializations are 100 bytes.
[growth.log](growth.log) records the compiler hashes. Both helpers,
their field types, target calls and unwind programs agree with the
previous growth evidence. The allocator names in the model omit the
target's `_rjem_` prefix. The allocator itself remains external.

[offline.log](offline.log) records 6,665 rejected code changes, 12
accepted changes inside masks and 984 rejected frame changes. Each
of the 105 placed displacements also fails a one-bit change that the
original mask would have accepted. The checks reject six alternative
workers, six consumers, six encoders, 204 substitutions at the six
reserve fields, two shifted path pointers and 18 exchanged LSDA
pointers. [tests.log](tests.log) records 13 passing synthetic tests of
the independently built probes, including empty, split and malformed
input, carry and saturation cases. No captured program ran.

## Reproduce

Run from the repository root with the pinned node, Linux x86-64,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0, GNU ar 2.42,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and the locked crates
cached offline. [First](build-a.log) and [second](build-b.log) build
logs retain vendored shlex and rayon-core warnings. Checkout prefixes
are shortened to `./` in the Cargo logs. The compiler archive extraction
was extended after those builds to include record-crate members for the
growth controls. Re-extraction used the same completed archives.

```sh
set -eu
p=research/work-items/RE-009-i3910-rayon-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
mkdir -p work
python3 -B "$p/audit.py" >work/rayon-link.log
cmp work/rayon-link.log "$p/offline.log"
python3 -OB "$p/audit.py" >work/rayon-link-opt.log
cmp work/rayon-link-opt.log "$p/offline.log"
for out in work/rayon-link-a work/rayon-link-b; do
    bash "$p/rebuild.sh" "$out" >"$out.log" 2>&1
    python3 -B "$p/capture.py" "$out"
done
bash "$p/test.sh" work/rayon-link-a
bash "$p/growth.sh" work/rayon-link-a work/rayon-link-extra
python3 -B "$p/growth.py" work/rayon-link-extra
```

Recording used `--record` on capture and audit. Ordinary replay compares
the stored results. Exact linker order of the three dispatchers, the
remaining same-build child functions, original Rust types, complete native
linkage and full node equivalence remain open.
