# RE-009 #3910 · Recursive checkpoint directory set clones

For Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, two recursive clones match **2,410/2,410 raw bytes** using unique compatible destructors. The third matches **1,197/1,205** with two cleanup operands left unset. A separate conditional prediction matches those last eight bytes. These are three existing `foundation / rust-alloc` registrations. No interval, first-party coverage or milestone is added.

| Checkpoint call | Clone subtree | Previous raw | Scoped raw | Remaining masks | FDE | LSDA |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `0x25d4004` | `0x245ff70` | 1,167 | 1,205 | 0 | `0x110ecd4` | `0x21c64c` |
| `0x4468fa4` | `0x391def0` | 1,167 | 1,205 | 0 | `0x1225d18` | `0x2d3d74` |
| `0x59ffb14` | `0x5223620` | 1,165 | 1,197 | 2 | `0x13337fc` | `0x399134` |

[placed.bin](placed.bin) contains the first two complete links. [masked.bin](masked.bin) leaves the two PLT32 fields at +1148 and +1187 of the third function at their original compiler zeros. [conditional.bin](conditional.bin) is a mutually exclusive version of that third function. Its result requires the direct-caller assumption below. The old records had ten four-byte masks per clone. The [original evidence chains](prior.json) retain the initial 34-field Wave 4 sections, the 12-field external link and the ten-field constant-reference link. The respective combined raw counts are 3,211, 3,475 and 3,499. The scoped result reaches 3,607/3,615 with two masks. The conditional result reaches 3,615/3,615 with none.

## Evidence independent of the clone operands

The [earlier cleanup study](../RE-009-node115-checkpoint-scan-calls/clone-cleanup/) had already identified these concrete paths using supplied helper bindings. This study tests whether independent inputs predict the operands with all three clone bodies unavailable. The [earlier scan link](../RE-009-i3910-home-placement/) used a reference inside each clone for the adjacent outer Location. That reference and the prior placement decisions are excluded from this predictor. The starting ranges themselves are known.

1. [clone.rs](clone.rs) instantiates public Rust collection APIs with the [previously verified allocator declaration probe](../RE-009-i3910-treemap37/adapter.rs). One low-priority job on existing Boat 09 used one CPU at nice 17, with a 1,024,000 KiB virtual-memory limit. Rust 1.95.0, six CGUs, release optimization, overflow checks and ThinLTO produce the complete `BTreeSet<String>` wrapper, recursive section and 196-byte destructor. [capture.py](capture.py) follows emitted symbol names, including LLVM suffixes across units, and records the bytes, relocations, frames and compiler data in [compiler.json](compiler.json). [build.log](build.log) pins the toolchain, sysroot and object files. The linker callback retains ET_REL files only.
2. [verify.py](verify.py) checks the full ELF digest and fills all three code ranges with zero, then repeats with `cc`. Each run removes all three FDEs and refuses overlaps. Six remaining FDEs have length 1,205. None agrees outside the emitted fields. [predict.py](predict.py) must produce the same [binding plan](predictions.json) for both fills. All raw code comparisons and earlier clone links are consulted after prediction.
3. The emitted calls at +53 and +312 resolve to the same STT_FUNC as the clone itself. Seven [linked support sections](support.json) each match a unique complete disjoint FDE and a unique RELATIVE GOT slot. Named `memcpy` GLOB_DAT and `_Unwind_Resume` JUMP_SLOT plus its PLT stub resolve the two external symbols. Each four-byte field starts at zero and receives `S + A - P` with addend −4.
4. The [unlinked checkpoint scan probes](../RE-009-i3910-home-placement/probes.json) identify the two exact-height selectors and one standalone scan using their complete bodies outside compiler fields. Only the standalone scan probe has the same 1,205-byte child as the new build. The inline probes emit 1,196 bytes for their child. Their own calls, iterator references, locations and cleanup paths remain useful direct evidence.
5. The fresh compiler produces two assertion strings and five Location objects, including map.rs line 269 column 63 and node.rs lines 694, 698, 670 and 240. Eight data fields use these seven objects. Candidate Locations require their full path via RELATIVE, length, line and column. The map Location and line 306 column 46 outer record are adjacent in every candidate pair. Every scanner independently points to that next object.
6. To select among repeated data copies, inspect complete disjoint 500–5,100 byte FDEs within 1 MiB of each clone. Require a direct call back to the function, the five named panic and allocation slots, and all seven emitted records. The 56, 51 and 149 complete siblings agree within the respective neighborhoods. The incomplete sibling at `0x2463d40` lacks the line 670 reference and agrees on the other six. This assumes the observed local data sharing extends to each held-out clone.

## The two cleanup choices

Each scanner calls the same iterator four times. The scanner's clone call lands on the original tree cleanup if it unwinds. The LSDA directs both selectors to +3408 and the standalone scanner to +2901. Each landing passes `rsp+0xa8` to its outer destructor. The clone's two cleanup calls use `rsp+8` for the partial map. Both calls have the same emitted destructor symbol. If that cleanup itself throws, the LSDA range +1142 through +1190 selects the handler at +1199.

The scoped placement rule requires the partial-map destructor to have the complete 196-byte emitted shape, the independently bound sized deallocator and two calls to the same iterator used by that scanner. This is an assumption about sharing within the concrete checkpoint tree family. It does not require the scanner and the clone to use the same destructor address.

| Scanner FDE | Iterator | Outer cleanup | All compatible partial-map cleanups |
| --- | --- | --- | --- |
| `0x25d3f20` | `0x24495b0` | `0x2472d50` | `0x2472d50` |
| `0x4468e30` | `0x3909c40` | `0x392f780` | `0x392f780` |
| `0x59ffa30` | `0x51ded00` | `0x524ebc0` | `0x51b6100` and `0x524ebc0` |

All four candidate destructors link exactly after binding their two iterator calls and the sized deallocator. Every compiler frame agrees. The matching destructor and iterator layout alone cannot separate the last pair.

### Conditional prediction for `0x5223620`

[liveness.py](liveness.py) assumes every retained copy of this destructor family has a direct `E8` or `E9` user. This is an empirical linker assumption. While the three roots are hidden, 230 direct calls or jumps at decoded instruction boundaries reach 37 of the 38 compatible copies. Only `0x51b6100` lacks such a user. The scanner's own destructor at `0x524ebc0` has three references in two disjoint FDEs.

An additional scan tests 95,542,043 possible four-byte field starts in file-backed allocated sections, excluding EH headers, frames and dynamic relocation tables. No signed field ending at the next IP leads to `0x51b6100`. Neither the dynamic symbol table nor the addends of `.rela.dyn` and `.rela.plt` supply it. This cannot exclude arbitrary computed addresses, references to interior bytes, grouped section retention or unused linked code.

As a control, remove all outgoing edges of each disjoint recursive sibling in turn from the incoming-edge census. Excluding the original missing copy, predict the newly unreferenced destructor before checking the removed edges. Of the 22 siblings with twin calls into this family, six yield a unique prediction and all six agree. The other 16 leave no new unreferenced copy and the rule abstains. This checks discrimination under the assumption. It cannot prove the linker always discards unused code.

With that condition, `0x51b6100` is predicted before comparison. Using `0x524ebc0` changes all eight operand bytes. The [comparison](comparison.json) retains both digests and the conservative two-mask result separately. Do not combine the two branches as separate coverage.

## Unwind, controls and limits

All three clones agree in normalized CIE, Rust personality, range, CFA program including all padding, exception actions and the entire 92-byte compiler exception-table section. The parser consumes 89 bytes and the remaining three are zero. Each table covers 14 sites. The current six-unit profile avoids the excess four bytes of CFI padding observed by the earlier cleanup study. The verifier rejects 19 alternative bindings and 105 isolated bit flips, one for each emitted field and one outside them in every clone.

The `String` set is consistent with the [directory producer](../RE-009-i3910-home-scan/paths.rs) and [scan](../RE-009-i3910-home-scan/scan.rs). `Vec<u8>` and `PathBuf` can yield the same unlinked recursive bytes, field geometry and unwind. The destructor symbol group also includes both unit and set-marker values. A `u64` key emits 773 bytes. No nominal type uniqueness follows.

The fresh iterator has the right 938-byte length but different CFI and three shifted operands. It differs at 769 of 906 fixed positions. The three [separate Wave 20 links](../RE-002-node115-wave20-mono-link/) reproduce the actual iterator bodies and are rechecked without masks. This packet does not establish one coherent linked build, allocator internals, runtime state or whole-node identity. Neither captured code nor any generated probe ran. Probe code is MIT. Sysroot material retains the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

## Reproduction

From the repository root with the authenticated artifact and Capstone, replay the [saved comparison](offline.log). NumPy is optional for the byte-aligned census.

```sh
p=research/work-items/RE-009-i3910-clone38
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the [fresh object comparison](fresh.log) on Linux with the pinned rustc available locally, run

```sh
p=research/work-items/RE-009-i3910-clone38
bash "$p/build.sh" work/clone38
python3 -B "$p/verify.py" --objects work/clone38/objects
```
