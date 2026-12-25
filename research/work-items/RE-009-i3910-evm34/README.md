# RE-009 #3910 · Four EVM functions in the Storage inventory

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can we place the remaining references while withholding every byte of all
four functions at once? All four predictions match the complete FDE ranges.
The private commit cleanup depends on the compiler and linker assumptions below.

| Start | Role inferred from the Rust models | Previous raw | New raw | Previously open fields | All fields checked |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x22dc350 | Reth115 byte visitor | 188 | 203 | 4 | 6 |
| 0x38c3240 | EVM DB commit | 2,123 | 2,129 | 2 | 35 |
| 0x38c3aa0 | Pretty JSON NoEvmDb marker | 931 | 974 | 14 | 17 |
| 0x38c3e70 | Compact MessagePack DbAccountInfo writer | 587 | 631 | 13 | 13 |
| **Total** | | **3,829** | **3,937** | **33** | **71** |

These are four existing EVM-owned intervals with 108 more matching positions.
The counted extent and component attribution stay fixed. The original
[prior candidates](prior.json) include all earlier comparisons. Three are
from `179a52a43aab2940dcc59a4d27a533f2aab40afc`. The commit uses the
[later bounded placement](../RE-009-i3910-commit-placement/), retaining the
upstream row inside it. The upstream shard digests in `prior.json` identify
the baseline before that replacement.

## Finding the private account cleanup

In the [commit harness](../RE-009-i3910-storage-dec24-evm-state-commit/harness/),
the relocations at +0x7b7 and +0x835 name the **same local section** in
the post-ThinLTO [compiler object](private-unit.bin). Both are
`R_X86_64_PLT32`, symbol index 2, addend −4. That symbol is `STB_LOCAL`
and `STT_SECTION`. Section 3 has one local 95-byte
`drop_in_place<Option<Box<state::AccountInfo>>>` at offset zero and no
COMDAT group. Section 13 contains the whole commit. The compiler supplies
35 fields and the exact 2,129-byte pre-placement body. Nine #115 FDEs match
the helper outside its four compiler fields. All nine agree in unwind
semantics, allowing four terminal padding bytes on one copy.

[barriers.py](barriers.py) tests which of these copies could be in the same
linker input as the commit. Its premises are explicit.

1. The original link retained the local reference and helper in a single
   object as in these builds. A promotion to a global symbol or cross-object
   identical-code folding could defeat this inference.
2. For the shared Rust personality CIE the linker keeps each input's FDEs
   together and preserves terminal padding. LLVM emits ordinary FDEs aligned
   to four bytes and rounds the input section to eight at its end. Four to
   seven trailing `DW_CFA_nop` operations therefore mark an input end.
   A smaller count tells us nothing about a boundary. The decoder parses the
   augmentation and each CFA operand before counting nops.

There are 48,005 FDEs for CIE 0x103d604, ordered monotonically by code
address in this ELF. Of those, 232 have the extra padding. The nearest
markers span **(0x2f1da70, 0x3b82620]**. The lower marker has five nops
and the upper one has four. This interval can include many objects.
Only **0x38ebf50** of the nine copies lies in it. Dropping the lower bound
leaves three candidates and dropping the upper leaves seven. Both fields
are predicted before examining external caller counts. A second check
correctly predicts the destinations of all nine independently decoded direct
references to the eight other copies. The earlier argument about section
retention and absent direct users is unnecessary for this selector.

[compiler.py](compiler.py) checks two clean builds against all ten retained
Rust object digests. Four of their 386 input FDEs have the extra padding,
each at an input end. The script then asks LLD for the input map of a link
with the same commit object, and checks six further links with 8, 16 or 24
codegen units and producer crate aliases. Each link has 113 FDEs from
eight inputs for the relevant CIE. Every input is contiguous there and
each of the four extra-padded records ends its input. Both calls resolve
to the same private helper. Two aliases put the owner first and the other
builds put the helper first. Neither crate name nor relative order chooses
the helper. These controlled links test the assumptions without recovering
the actual #115 object graph.

## Independent visitor and writer references

[disjoint.py](disjoint.py) compares 16 other complete functions to the
original compiler bodies after excluding only their recorded relocation
fields. It decodes and checks every field boundary. Eight witnesses have
one match among the other indexed FDEs. For six repeated templates,
a shared operand with a unique witness identifies a single suitable copy.
In the remaining pairs, 0x38d0970 / 0x38d1250 and 0x38c6d60 / 0x38c7640,
all operands used here agree. [records.json](records.json) retains the
candidate lists, witness instructions and resolved operands.

* The transaction byte visitor at 0x22dc0f0 identifies five contiguous
  variant slices. The one-case table follows them at 0x642d0b8. Its
  sibling string visitor and a separate consumer agree on that address.
  Three visitors share the error routine at 0x17fbba0. The byte visitor
  supplies the lossy conversion and allocator slots. The account writer
  corroborates the allocator. The dynamic symbols supply the unwind PLT.
* The HyperEvm MessagePack writer at 0x434af20 uses the EvmDbSerde and
  NoEvmDb literals together. The latter is at 0x7a0323. Other JSON writers
  share the capacity and escaping helpers and the same overflow handler
  and Location at 0x646ed90, serde_json/src/ser.rs line 2022 column 9.
* The [original journal object](../RE-009-i3910-account-journal/bodies.bin)
  at 0x38dd130 supplies the b, n and c keys. Each has a corroborating writer.
  The later journal placement uses the held-out account function and would
  be circular. The account putter confirms both mergeable empty-hash halves
  separately from the identical contiguous constant. The MessagePack writers
  agree on length, key and unsigned-integer calls. Of two U256 / fixed-byte
  pairs in 0x412be10, only one shares the U256 call at 0x43c43a0 with the
  writer family at 0x38c1040. This selects fixed32 at 0x3d3fa20.

## Replay and limits

Run from the repository root with the pinned ELF, Python 3.12, Capstone
5.0.7 and pyelftools 0.33. The last two commands additionally use Linux
x86-64 rustc 1.95.0, LLVM 22.1.2 and LLD. All builds are offline.

```sh
P=research/work-items/RE-009-i3910-evm34
(cd "$P" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$P/INPUTS.sha256"
python3 -B "$P/replay.py"
CARGO_NET_OFFLINE=true python3 -B "$P/replay.py" --fresh
CARGO_NET_OFFLINE=true python3 -B "$P/compiler.py"
```

The default replay uses the previous bounded commit prediction for its 33
already resolved operands. Both new fields were blank there. The fresh run
also regenerates the other 33 from Rust objects, separate checkpoint calls,
the earlier sibling cleanups and cold paths with all four callers withheld.
It checks the previous bounded prediction as well as the new complete one.
The other three callers use retained compiler bytes. Each declared field
is overwritten with the little-endian displacement S + A − P, where S
identifies the symbol, PLT entry or GOT slot. Historical reports containing
destinations are checked after prediction against the projection in
[compiler.json](compiler.json). Target function bytes are restored only
after the four predictions, then authenticated and compared without masks.

The [offline run](offline.log) rejects a bit flip at every byte, a one-byte
shift and truncation per function, and 71 field mutations that still pass
the compiler masks. It rejects 61 competing placements, including each of
the eight alternate helpers at either site and both together, three other
Reth115 tables, 28 equivalent Location records, three more marker strings
and three account substitutions. The fresh run also repeats the earlier
cleanup and role-swap controls.

These results predict four instruction streams at fixed #115 addresses.
The commit uses a modeled Rust layout and the previous cache initializer
extent mismatch remains open. Neither the original build configuration,
the runtime effects of these calls, nor Storage completeness follows from
the matches. No captured code was executed.
