# RE-002 #3929: compiled Rust ownership for six indexed control subtrees

Component: elf / RR04 data and executable integration. Target: Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference baseline: `32d4ba6fa` (fresh origin/main branch; prior branches retained).
Pre-commit origin/main refresh: `9228a69fa`; address searches there still find
only the prior structural ownership packet. No merge or rebase was performed.
New independently authored code and documentation: MIT.

## Missing proof and scope

The earlier jemalloc-control packet already classified all 69 residual RR04
self pointers. The arena-index ABI and arena-slot-prepare commits already
cover mutable arena selection and slot publication. They are not re-claimed.
The native jemalloc source-link registry already matches these six callbacks;
rebuilding them again would not close the outstanding data-integration gap.
The source-link packet also already compares raw data storage and constrains
its placement with function-pointer relocations. In its `rebuild.py`,
`data_locations` selects only `.text` destinations for the relocation anchor
set, then compares unrelocated file content; the subsequent fixup loop emits
text sections. Thus that existing proof does not independently validate the
selected name and child pointer relocation values from source data objects.
This packet adds precisely that check for **45 name + seven child pointer
fields (52 non-code relocation fields)**. Its 44 function-pointer checks and
raw-storage equality are supporting controls, not new byte-coverage credit.

This packet supplies the missing **typed Rust data construction and complete
symbolic relocation comparison** for six indexed descriptors and the entire
named subtrees returned by their callbacks. `trees.rs` defines the record
constructors and statics using names, counts, child arrays and external
function symbols. It contains no captured bytes, instruction sequences,
`include_bytes!`, assembly or address-valued pointer initializers. Its static
declarations were transcribed from the observed semantic field inventory;
`layout.json` retains that inventory independently of the compiled object.
Original addresses in symbol names serve as an explicit placement/link map.

The result covers **45 named nodes in 13 arrays, six descriptors, 36 distinct
NUL-terminated names, 1,896 record bytes + 381 name bytes, and all 96 pointer
relocations**. This includes the nested bins mutex branch. Root-path links
and both callback dispatch sites establish how the reconstructed objects
are consumed. This is a new data comparison, not additional callback code
coverage or full RR04 completion.

| Control subtree | Descriptor VA | Callback FDE start | Returned node VA | Inclusive index bound |
| --- | --- | --- | --- | ---: |
| arenas.bin | 0x64ddf50 | 0x636c7c0 | 0x64ddf60 | 36 |
| arenas.lextent | 0x64dded0 | 0x636c7e0 | 0x64ddee0 | 196 |
| stats.arenas.&lt;index&gt;.bins | 0x64dd420 | 0x636c800 | 0x64dd440 | 36 |
| stats.arenas.&lt;index&gt;.lextents | 0x64dd330 | 0x636c820 | 0x64dd340 | 196 |
| stats.arenas.&lt;index&gt;.extents | 0x64dd1e0 | 0x636c840 | 0x64dd200 | 198 |
| stats.arenas.&lt;index&gt;.hpa_shard.nonfull_slabs | 0x64dbf20 | 0x636c860 | 0x64dbf40 | 63 |

## Observations and attribution

All coordinates are original ELF VAs, with original file offsets recorded.
`observations.json` preserves selected raw storage, original 24-byte RELA
records and their offsets, source symbolic relocation records, full callback
disassembly with instruction bytes, caller slices, FDE boundaries and hashes.
No whole dump or synthetic byte transplant is included.

The named record's 40-byte representation has tag 1 at +0, name at +8,
count at +16, children at +24, handler at +32. Branch constructors derive
the count from the Rust child slice and clear the handler; leaf constructors
clear count/children. The index descriptor is 16 bytes: zero tag and callback
pointer at +8. `repr(C)` fixes field ordering; fresh object size checks
establish the emitted 40/16-byte layouts. Using a u64 for the tag reproduces
the observed zero upper bytes; this does not claim the original source type.

Every function pointer resolves to an actual FDE start: 38 leaf handlers
plus six index callbacks. These **44 functions are explicit externals**.
Handler declarations are address-only placeholders; their true call
signatures and semantics are not reconstructed or exercised here. Callback
signatures are supported by RCX index/RDI context/RSI MIB/RDX count forwarding
at `[0x636e668,0x636e68f)` and `[0x63a8b59,0x63a8b7d)`. These are slices,
not separately claimed function bodies; the enclosing FDEs are recorded.

The six full callback FDEs are 25 or 28 bytes each (159 bytes total), ending
in RET before INT3 padding. Each decodes completely to ENDBR64, unsigned
RCX compare, zero EDX, RIP-relative root LEA, CMOVA to zero, RET. They have
no calls or jumps. The six LEA destinations are exactly the source data
roots, and the descriptor relocations point back to those same callbacks.
The statically observed bound includes equality; runtime reachability of
every accepted index is not inferred.

The replay also follows named children from root 0x64da4c0 to each parent
and verifies the parent's +24 RELATIVE edge to its descriptor. For the
stats.arenas index bridge, it resolves the returned named node from the
actual callback LEA. Its state predicate remains covered only by the prior
arena-index packet. The closure check visits every node in the selected
arrays and rejects missing or extra records. NUL names are compared through
their terminator; the last complete record in each array is compared too.

The seed catalogue has no inferred address seeds. Boundaries here come
from authenticated FDE records and complete decoding, not comments or
executable-section membership. Searches of packet READMEs, all-branch commit
history and native byte-window records found structural and callback-code
coverage, but no typed data-object comparison for these six subtrees.
Jemalloc/control-field semantic labels remain attribution supported by
those prior records; machine addresses and layout are direct observations.

## Build, comparison and replay

Run from repository root without arguments:

```sh
python3 research/work-items/RE-002-i3929-elf-ownership-indexed-static-trees/replay.py
```

Requirements: Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and
rustc 1.95.0 (59807616e 2026-04-14), Linux x86-64, authenticated target.
The replay compiles twice, sequentially (at most one build job), using:

```sh
rustc --edition=2021 --crate-type=lib --emit=obj -C opt-level=2 \
  -C relocation-model=pic research/work-items/RE-002-i3929-elf-ownership-indexed-static-trees/trees.rs \
  -o work/worker46-indexed-static-trees/trees1.o
```

There are no Cargo dependencies/lockfile, downloads, linker invocation or
captured-code execution. Only ignored `work/` files are written by normal
replay. `--record` is an authoring option, not the verification command.
The full target digest and frozen observations are checked on every replay.

The two object files must be byte-identical. Each defined symbol must have
the expected complete size; the entire undefined-symbol set must equal the
44 declared dependencies. Source R_X86_64_64 relocations are resolved through
the explicit symbol placement map, including addends. Their locations and
targets must equal the target R_X86_64_RELATIVE plan exactly. Both plans
are then applied at load base zero and all bytes compared. This comparison
uses **no masks**. Raw unrelocated storage is additionally equal for all
2,277 bytes; this is not a claim that the resulting object/ELF itself equals
the target, or that zero pointer storage alone proves integration.

Nine negative controls must fail: changed tag, tag padding, child count,
child pointer shifted one byte, omitted relocation, truncated final field,
changed name content, callback shifted off its FDE start, and a separately
compiled Rust branch constructor using `children.len() + 1`. The last
control changes actual authored logic, recompiles it and compares its data;
it does not merely modify expected target bytes. No artifact is modified.
`offline.log` records exact counts and both-build object SHA-256.

## Verification and limits

The initial focused replay and all nine controls passed. `make doctor verify`
passed on the initial clean baseline; final checks and reproduction are
recorded in `verification.log`. Full suite/catalogue checks are delegated to
the coordinator by the assignment. No registry or acceptance gate is changed.

No new code-body identity, leaf-handler behavior, runtime tree traversal,
allocator state validity, source graph closure, linked executable layout,
ASLR loader execution or whole-ELF identity is claimed. The compiled object
has unresolved functions intentionally; target-coordinate placement is an
explicit comparison assumption, not an actual integrated link. The selected
subtrees are complete within the stated roots, but other RR04 data remains
outside the denominator. Next: integrate these typed data definitions with
the existing callback/handler source builds and prove their linked placement
without relying on an externally supplied target-coordinate map.
