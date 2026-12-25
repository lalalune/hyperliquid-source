# RE-009 #3910 · Storage calls into 13 mixed-owner functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The registry baseline is `1bdddf242ac2536315b5dd94124278076208a1f1`.
This is static evidence for destinations used by Storage. No captured program ran.

## Result

Across 13 complete FDE extents the previous compiler excerpts matched 2,843
of 3,098 bytes directly. Placing the 71 previously masked fields matched
3,098 of 3,098, a gain of **255 raw bytes**. All 13 revised bodies use
the ordinary unmasked comparison. Every existing registration, ID, component
and dependency survives in the proposal, including the complete previous
entry in `prior_candidate`. The 105 additional data bytes are separate from
the code gain. These results leave the full node and Storage gates open.

| Start | Role | Previous raw | Placed | Fields |
|---|---|---:|---:|---:|
| 0x21d3670 | FileSnapshot field visitor | 203 | 223 | 5 |
| 0x22ebab0 | EvmBlock U8 deserialization error | 128 | 147 | 5 |
| 0x2df9c40 | Consensus future drop | 133 | 163 | 8 |
| 0x44dcd70 | String formatting writer | 15 | 19 | 1 |
| 0x3f46d80 | anyhow object_drop_front | 69 | 72 | 1 |
| 0x4661d50 | Account journal map entry | 320 | 352 | 9 |
| 0x5616320 | String formatting adapter | 16 | 19 | 1 |
| 0x15ea310 | Duration diagnostic | 527 | 575 | 12 |
| 0x292c660 | Validator Debug | 67 | 71 | 1 |
| 0x2d48550 | Consensus stage Debug | 39 | 47 | 2 |
| 0x36c6100 | LtHash row expansion | 362 | 398 | 9 |
| 0x5b37320 | Rayon 59-slot zip bridge | 694 | 715 | 6 |
| 0x5b1e430 | Recursive branch cleanup | 270 | 297 | 11 |

## What was withheld

`compiler.json` retains the registered Rust source bytes outside the 71 fields.
All 71 four-byte words were cleared before inference, including 32 nonzero
words in historical links. Twenty-two other fixed references are retained
as inputs and reported separately in `comparison.json`. `hints.json` contains
only prelink function names and fingerprints, taken from the serializer,
Rayon and expansion compiler records. The earlier binary inputs and mask
pointers are checked against these reduced forms after placement.

`redact.py` verifies the node digest and replaces each caller through its
next 16-byte alignment, its search-index row, and its full gap between
exterior FDEs before disassembly. `predict.py` runs this twice with fills
0x55 and 0xcc. It never imports `previous.json`, target body digests, or the
comparison checker. Other code, data and dynamic relocations remain visible.
The forward predictions are conditional on the known starts, extents,
historical roles and disjoint linked context. This tests placements in one
specific artifact. It does not infer a complete linker order.

The identical predictions were frozen before first comparison as
`5c3db101b5f096c7ff55fb29bea899f3bb6c8d19d716734cb0eb800062114bbc`.
`trial.log` is the first unblinded residual report. `replay.py` requires that
same prediction again, checks every FDE boundary and operand, and calls
the unchanged `byte_progress.compare`. PC-relative words use the effective
address minus the address following the displacement. Duration offsets 153
and 340 additionally skip one trailing immediate byte. Section offsets and
the high half of the initialization vector already refer to effective
addresses, so the original addend is not applied twice.

## Placement evidence and assumptions

* The field visitor has two calls from 0x1fba100. Its four duplicate-field
  branches supply the exact text pointers for lengths 4, 12, 16 and 20.
  A unique relative jump table dispatches these to offsets 53, 84, 162
  and 125, with offset 205 for the absent 8-byte key. The four retained
  comparisons use the imported bcmp slot.
* The left EVM decoder names EvmBlockWire. Three tables point to compatible
  25-byte methods for the corresponding enum label. The one nearest the
  right neighbor's TransactionSignedWire table also has the nearest method.
  Across 18 U8 error prefixes, the unexpected-value formatter and message
  are shared. The other two helpers occur in three pairs. The right
  neighbor selects one pair. This uses local code generation order.
* Two disjoint 163-byte future drops agree on all shared destinations.
  For their two local calls, take the matching smaller functions inside
  the span of the caller starts of each drop. This predicts both known
  examples before applying it to the 25 observed edges of 0x2df9c40.
  There are five possible 213-byte bodies and 31 possible 79-byte bodies
  globally. One of each lies inside this span. This span is an empirical
  placement rule. The ingress search is limited to the direct and
  RIP-relative forms recognized in `redact.py`.
* The String writer occurs in six method tables of the same shape.
  The selected writer lies between the table's 108-byte string method
  and its 21-byte destructor in address order. All nine other multi-table
  examples satisfying the size and layout filters pass this rule. For
  anyhow, two paired object destructors and both adjacent bodies call
  0x3f80af0 at offset 18. The adjacent 72-byte destructor frees 72 bytes
  where the subject frees 80. Their shared call is the relevant evidence.
* 0x38dd130 calls the map entry once and also calls two other entries.
  They share escaping, buffer growth, panic and error references. Of
  17 compatible integer writers, 0x46ef580 is independently nearest by
  function address and by panic-location order. This selection depends
  on locality. The unmodified Storage reference checker separately accepts
  all nine fields of the earlier journal compiler record after unblinding.
* All 43 disjoint string-format adapters agree. Both diagnostic-format
  peers agree at all 18 operands, including six retained ones. Nine
  Validator-shaped functions share the retained formatter operands.
  The typed Validator literal distinguishes the selected Debug instance.
  The six stage names in source order uniquely select a length vector
  and an array of six relative pointers.
* The public BLAKE3 dependency has four exact, unique earlier linked
  matches in the RE-002 Rust and update packets. Resolve their GOT slots
  or direct call according to the compiler symbols. Three separate table
  constructors agree on the initialization constant, both halves, the
  two library calls and the memory imports. Release reuses the same symbol
  as the landing path.
* For Rayon, 0x57c3b30 supplies the worker getter. Two join bodies call
  the withheld bridge. The 964-byte one has a single ingress from a
  164-byte worker helper at offset 81, with the expected TLS displacement
  and global registry call. The 983-byte one has different callers.
  Twenty-eight neighboring split sites corroborate the local literal
  pool and the source locations. The mutable slot split precedes the
  owned array drain split. The array producer comes from Rayon 1.10.0.
* Twelve visible branch destructors call the same root on both cleanup
  paths. Three observable roots recurse into themselves and four other
  functions point to the withheld fourth root. Assuming the same recursion
  for this root predicts both calls, at offsets 97 and 209.

`controls.json` retains all 98 distinct wrong substitutions. Each passes
the old relocation mask and fails the raw comparison. One-bit changes
at every code byte, shifted bodies, truncations and changed displacements
also fail. Unwind boundaries are checked against actual FDEs. This packet
does not reconstruct or register new unwind programs, claim every deeper
callee, or establish runtime reachability.

## Independent compiler data and controls

Two fresh Linux builds used Rust 1.95.0 (LLVM 22.1.2), an existing Boat 09
container, one CPU with nice 17, and locked offline Cargo. The stage harness
has two users of its Debug tables. It emits the same 47-byte body outside
the two PC-relative words. A single user also emits 47 bytes but uses
relative entries, and the isolated library in `stage.rs` emits 43 bytes.
Both controls are retained. The 48-byte vector of six lengths agrees
between the two-user and isolated builds.

The registered dispatch harness compiles the actual 59-slot function in
`src/node115-db/checkpoint-hash/dispatch.rs`. Only its post-ThinLTO objects
are needed. The existing prefixed jemalloc configuration bypasses the
native allocator build and the collector takes the linker's inputs. This
does not test a runnable allocator or a full node link. The bridge agrees
outside all nine compiler fields, including the three fixed inputs from
the earlier placement. Four compiler helper bodies also pass comparison
outside their recorded fields. The getter and worker use the checker's
register-preserving GOTTPOFF initial-exec to local-exec relaxation. Both
identify the same TLS variable and the same linked offset. Opcode
corruptions are rejected.

The two builds used different absolute directories. The raw object
captures differ in symbol and anonymous object identifiers. The comparison
in `objects.py` renumbers Rust hash suffixes, LLVM suffixes and anonymous
identifiers by first occurrence. It retains their alias relationships,
all code and data bytes, the fields, and the anonymous data reached by
each of the four helper records. The two complete captured records are
retained. `build.log`, `moved.log` and `object-check.log` give the results.

| Address | Supplied object | Bytes | RELATIVE slots |
|---|---|---:|---:|
| 0x6180a8 | Consensus stage lengths | 48 | 0 |
| 0x93ebae | Shared Rayon split message | 9 | 0 |
| 0x64bcc08 | Mutable slice split location, line 984 column 40 | 24 | 1 |
| 0x64bcbd8 | Drain split location, line 221 column 35 | 24 | 1 |

The data addresses are read from the frozen code plan, whose construction
can see the disjoint data. Their contents come independently from the
compiler captures. `confirm.py` checks the full path for each location by
unique string search, every raw byte and each RELATIVE addend. There are
89 non-relocation bytes and 16 file bytes under dynamic relocations.
All 105 file bytes agree. The six stage pointer addends are also recovered
from the compiler's grouping of the names and verified at 0x6453500.
The checker rejects that separate 48-byte object because it consists
entirely of RELATIVE slots. No coverage is proposed for it. Other directly
examined data already have registry owners, as recorded in `registry.log`.

## Replay

Use the repository root with the pinned node, Python 3, Capstone and
pyelftools. The main replay does not require a compiler or Git history.

```sh
p=research/work-items/RE-009-i3910-mixed41
bash "$p/replay.sh"
python3 -B "$p/scan.py" 1bdddf242ac2536315b5dd94124278076208a1f1
python3 -B "$p/proposal.py" all
```

The scan needs the specified local Git revision. Without it, use
`python3 -B "$p/scan.py"` on the original or integrated tree.
`proposal.py code` omits data and `proposal.py data` emits only data.
The optional rebuild uses a new scratch directory on Linux x86-64.
Only the 37 external replay inputs and 786 optional build inputs named
in their two digest files are pinned here. The tool versions and exact
replay output are in `versions.log` and `offline.log`.

```sh
bash "$p/replay.sh" --rebuild "$PWD/work/mixed41-rebuild"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

New scripts and the isolated probe are MIT. The referenced Rust, Rayon,
BLAKE3, serde, anyhow and other dependency artifacts retain their
original license terms.
