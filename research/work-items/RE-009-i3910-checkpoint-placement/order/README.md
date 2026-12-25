# RE-009 #3910 · Can link order identify the checkpoint folds?

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection only. No additional windows or gate change.

## Result

The two dispatcher fields at 0x3d4bc27 and 0x3d4bea7 remain inputs to the
[parent comparison](../README.md). Two real Rust links give a counterexample
to deducing their roles from the order and addresses of the measured functions.
Changing only the Rust crate metadata from the default to `order-8` exchanges
the first two fold specializations. The following measurements agree across
the two links.

* The complete unlinked bytes and relocation offsets of four scans, three
  decoders, three folds and three dispatchers agree for each role.
* All ten non-fold functions have the same linked addresses. The three
  639-byte folds start at the same three addresses, with one byte of
  alignment after each of the first two. The compiler FDEs after omitting
  the object-relative CIE offsets, and the complete LSDAs, also agree.
* All scan-to-fold and fold-to-dispatcher call offsets agree.
  The source associations follow the compiler's own relocations.

| Probe VA | Default metadata | Metadata `order-8` |
| --- | --- | --- |
| 0x54370 | slot | account |
| 0x545f0 | account | slot |
| 0x54870 | contract | contract |

These are probe addresses. No inference maps their order to #115. The
Rust compiler orders these generic instances by mangled symbol spelling
within the observed codegen units. The linker preserves their section
order. A different metadata input changes the suffixes. The node has
no corresponding symbol table. The first two specializations above
suffice to disprove a general order rule over this measured exterior.
The experiment does not exclude other kinds of identifying evidence.

## What is predictable without any of the seven functions?

[blind.py](blind.py) uses the parent packet's compiler object and its
external bindings with 0x3d4a1f0..0x3d4c310 and
0x125b3c8..0x125b644 erased. The seven bodies, padding, seven FDEs and
exception tables are inaccessible to the placement logic. The node is
hashed for identity before erasure. No hash selects an assignment.
The script never opens a witness operand, a placed result or the parent
call ledger.

Each fold and each dispatcher has no remaining external direct call or
jump and no dynamic relative pointer. Hiding all seven bodies therefore
leaves three unmatched dispatchers. The
[earlier sole-callee rule](../../RE-006-node115-transport-4of4-dec24-raw-equal-wave5/alone.py)
hides just the window under consideration for that rule. Its successful
[fold comparisons](../../RE-009-node115-storage-4of4-dec24-raw-equal-wave5/README.md)
are compatible with this result. The other two calls determine which
dispatcher is left when only one fold is hidden.

[blind.json](blind.json) retains all six possible role assignments and
the per-bit agreement of their nine varying PLT32 fields. The full set
agrees on 8,434 of 8,452 whole bytes and 67,568 of 67,616 bits.
The two high bytes of each field are invariant. For all three dispatcher
calls the high half is `05 00` in little-endian order. This accounts for
three more predictable bytes than the parent simultaneous comparison
with all nine four-byte fields left zero. No complete new relocation
can be certified. The 48 variable bit positions are correlated and only
six distinct images occur.

Every single field partitions the six alternatives into three classes.
Of the 36 pairs of fields, 15 identify six distinct classes, 18 identify
five and three identify three. These are computed on the modeled inputs
alone. A useful further witness would be a node-specific link map giving
the specialization identities of two folds, or an independently reproduced
symbol and section ordering for the original compilation unit.

## Controlled builds

[build.sh](build.sh) runs 18 offline Rust 1.95.0 ThinLTO links with a
single source and the parent build's dependencies. Six runs use the
default metadata and 8, 12, 14, 16, 20 or 24 codegen units. The other
twelve use 14 units with `-Cmetadata=order-0` through `order-11`.
[extract.py](extract.py) reads the relocatable objects and GNU nm
records. The native references left unresolved in the parent probe
are permitted here too. None of these linked probes is executed.

[links.json](links.json) retains section indices, actual probe addresses,
symbol spellings apart from the ThinLTO module suffix, compiler hashes,
sizes and field offsets. [matrix.py](matrix.py) checks all variants and
all 13 measured roles. In [orders.tsv](orders.tsv), s, a and c denote slot,
account and contract. The three dispatchers shrink to 718 bytes at
16, 20 and 24 units. The other 15 builds match all 13 parent compiler
templates and exhibit all six fold orders. The target's disjoint decoder
and dispatcher orders differ from those in the counterexample links.
Three runs share the target dispatcher order. Their decoder orders
all differ from the target, and their fold orders disagree. None of the
15 runs shares both the target decoder and dispatcher order. No narrower
role assignment is justified by this sample.

The controls reject swaps of the linked addresses, section indices or
symbol names and changes to a body digest, CFI digest, LSDA digest or
dispatcher field offset. See [environment.log](environment.log),
[compile.log](compile.log), [matrix.log](matrix.log) and
[blind.log](blind.log).

## Replay

The recordings use the compiler and offline dependency cache from the
[parent experiment](../README.md). The original matrix used the support
dependencies at `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The first six
commands below check the retained records against the current copies of
the inputs without compilation.

```sh
set -eu
p=research/work-items/RE-009-i3910-checkpoint-placement
d="$p/order"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/blind.py"
python3 -B "$d/matrix.py"
```

The following optional strict matrix replay assumes the original support
crate identities and toolchain. The original source root was
`/home/user/storage-1223/base`. A new support source path can alter the
symbol order itself. In that case use the separate support lock replay
below to verify the actual code and placement results. Here `input` is
the historical parent build containing `librows.rlib`, `support` and
`target`. Use a new directory. Rustc emits many temporary files during
ThinLTO.

```sh
input=work/checkpoint-placement-a
out=work/checkpoint-order
bash "$d/build.sh" "$input" "$out" >"$out.log" 2>&1
python3 -B "$d/extract.py" "$out" >"$out.links.json"
python3 -B "$d/matrix.py" --replay "$out.links.json"
```

The compiler records retain absolute probe addresses. The replay requires
the same physical counterexample within the new links and compares all
section numbers, symbols, sizes, hashes, relocation offsets and linked
orders to the recordings. It permits a different absolute text location
in the rebuilt executables.

## Support lock replay

Revision `1a44c5446b56342ae2f52e78b93bf332fdf78dd0` includes the shlex
dependency of node115-db and its update to the checkpoint-hash lockfile.
The lock hash changes from `266993296cf556d10ac6f4516786e25c915538c3d0eab2bc2d6395c0d706cd28`
to `b34adc5cef5becfddaa9d9c9f363334dc16f3be6b51881b4d9e50e8d589913b8`.
The new pin is the sole change to the parent rebuild script. The
db-table-delete lock is unchanged.

The Linux scratch tree used the historical base plus the changes to
the 61 [input roots](subset.list) through this revision. An initial
archive extraction changed the line endings in 25 Windows project files
in the LZ4 vendor tree. Those copies were restored from their Git blobs.
A first build also exposed the three separately included node115-base
modules. The replay checks both the 8,318-file path and blob digest and
the [three includes](includes.sha256) before building. The digest is
`5cc70919584968986decd618061223fa21b128f05b1923cb7ddc2849fc12bc2e`.
To verify it against the frozen revision and check the included sources
in a checkout of that revision, run the following from the repository root.

```sh
rev=1a44c5446b56342ae2f52e78b93bf332fdf78dd0
git ls-tree -r --format='%(objectname) %(path)' "$rev" -- $(cat "$d/subset.list") |
    LC_ALL=C sort | sha256sum
sha256sum -c "$d/includes.sha256"
```

[lock-control.log](lock-control.log) records the original pin failing
against that overlay. [rebuild.sh](rebuild.sh) is a drop-in copy for the
parent directory and expects `probe.rs`, `rows.rs` and `capture.py`
beside it. With the drop-in at `$p/rebuild.sh`, the updated build and
its comparisons use the following commands.

```sh
export LIBCLANG_PATH=/usr/lib/llvm-18/lib
out=work/checkpoint-pin
bash "$p/rebuild.sh" "$out"
python3 -B "$d/replay.py" "$out" --registry
```

The [build log](lock-build.log) shows the shlex, Rayon and native binding
warnings, the successful three synthetic tests and the failed original
JSON comparison. The [raw objects](object-comparison.log) have different
hashes. The [Cargo fingerprints](support-paths.log) for Rayon recorded
different path and dependency identities in the two roots. This changes
the internal compiler labels, so a strict comparison of the two JSON
captures is unsuitable for the new path.

[replay.py](replay.py) first regenerates both JSON captures from their
own raw ELF objects. It compares all 20 compiler records per variant,
including every instruction byte and every operand offset, kind and
addend. It permits only a bijective change of symbol suffixes at the
three dispatcher definitions, their calls from the folds and the four
specified dispatcher reference sites. The three dispatcher section
indices may permute within the same set. All seven primary section
indices and all unwind payloads stay fixed. A swap of a fold call to
a different dispatcher, aliasing two helpers, changing a body, operand
or FDE and duplicating a section each trigger rejection.

The two captures differ from the originals in nine distinct compiler
labels each. Slot and contract dispatchers exchange sections 41 and 44.
[replay.log](replay.log) records the actual new compiler names and results.
The placement scripts run on those names before substitution. The six
files `raw.bin`, `group.bin`, `placed.bin`, `anchored.bin`, `unwind.bin` and
`calls.tsv` reproduce byte-for-byte. The two comparison JSON records
agree after applying the compiler label bijection. All seven unwind
records remain equal. Local verification with the registry enabled
reproduced the Linux replay log byte-for-byte.
