# RE-009 / #3910 / EVM save, selection and reopen

Linux x86-64 node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison with [Wave 4](../RE-009-i3910-storage-relocations-wave4/README.md)
and its upstream Rust bodies at `179a52a43aab2940dcc59a4d27a533f2aab40afc`.

All **31 remaining operands** match by independent placement. The prior
28 and the new 31 fields span 236 bytes. The four comparisons leave zero
masks and increase raw equality by 110 bytes. These historical Storage
candidates retain their EVM and Foundation owners. They add no new
first-party Storage extent.

| Start | Owner | Rust bytes equal | Wave 4 | After placement | New fields |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x38c2580` | evm | 236 | 256 | 271 / 271 | 4 |
| `0x3915d30` | evm | 658 | 706 | 751 / 751 | 12 |
| `0x422f030` | evm | 676 | 708 | 740 / 740 | 9 |
| `0x422f740` | foundation | 155 | 167 | 185 / 185 | 6 |
| Total | | 1,725 | 1,837 | 1,947 / 1,947 | 31 |

## Replay

At the repository root, with Python 3.12, Capstone 5.0.7 and the pinned
`artifacts/node/115/hl-node` available, run

```bash
set -eo pipefail
p=research/work-items/RE-009-i3910-save34
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
```

[verify.py](verify.py) authenticates the ELF, erases all four measured
code ranges in a private image, verifies their FDE bounds and forbids
overlapping code witnesses. The placement input consists of the original
[sidecar](../RE-009-node115-current-evm-snapshot/probe.rs),
[reopen](../RE-009-node115-exact-evm-restore/probe.rs) and
[savep](../RE-009-node115-checkpoint-savep/save.rs) compiler bodies,
zero-field RELAs and compiler symbol names. Historical target hex and
resolved operand annotations are excluded from the inference. Wave 4's
foundation witnesses, relative GOT slots, `memcpy` import and
`_Unwind_Resume` PLT stub independently regenerate the earlier subset.

Each signed 32-bit displacement is `S + A - (start + offset)`. Here
`A = -4`. Only after producing all four bodies does the verifier check
the prior [Wave 4 output](../RE-009-i3910-storage-relocations-wave4/placed.bin)
and compare against the unmodified measured bytes.
[records.json](records.json) gives each placement, scanned alternatives,
disjoint edge instructions, prior differences and exception comparisons.
[placed.bin](placed.bin) holds the four resulting compiler functions in
table order. The [log](offline.log) records 88 rejected controls, including
all 59 wrong-destination tests, twelve size, base or shift tests and
seventeen disjointness, witness or compiler-input tests.

## Placement evidence

Offsets after `+` in this section are decimal. The following are observed
relationships in this build. Linker order, CGU sharing and application
source roles are hypotheses tested against the held-out bytes.

* **Sidecar.** Save at `0x38c2e00` and load at `0x38c2690` both call
  the sidecar. The latter uses the unique `/lt_hashes.json` format and
  the same 19-byte borrowed formatter as the disjoint restore path.
  There are 44 possible formatter bodies. The sole Location naming
  `l1/src/evm/hash.rs` sits one 24-byte record before the load Location.
  The 740-byte hash writer occupies the only aligned slot between the
  matching cold-call sibling and the 834-byte height writer. Their
  FDEs also occur at equal intervals.
* **Reopen.** `0x38c56f0` and the pruning path agree on the checkpoint
  scan. The iterator release also occurs twice in `0x3d5dab0`. The
  separate `0x434b9f0` reopening path supplies the ordered preparation,
  restoration, hub and load edges. The preparation and hub functions
  agree on the owner cleanup. The hub's Result unwrap identifies the
  literal and eight-byte anyhow debug table. The remaining two adjacent
  `l1/src/evm/evm_db.rs` Locations, lines 91 and 94, have the same
  column. The order of the result and option unwraps predicts their use.
* **Writing the three hashes.** Nine other 740-byte bodies match after
  clearing the compiler's relocation fields. Only `0x422ed40` shares
  both diagnostic callees of the unique height writer `0x422f320`.
  It supplies the local two-space indent from three distinct pools.
  The two writers agree on the extension literal and comparison, parent
  setup, publication and error closures. Each freshly compiled serializer
  independently identifies one full FDE, 372 bytes at `0x38c20b0` and
  843 bytes at `0x38c2230`, with all three field labels in order.
  Using the sibling's two serializer calls would select unrelated code.
* **MessagePack error.** Shared compiler symbols with the JSON diagnostic
  select the path formatter, template, report and I/O drop. Three other
  MessagePack closures agree on the Display slot. The referent contains
  the four expected formatting arms. Six destructor templates survive
  the code comparison. Only `0x4232760` transfers to the same I/O drop.
  The separate caller at `0x421bb70` confirms that destructor by both
  direct call and vtable. The fresh probe's 173-byte I/O drop differs
  from the observed 209-byte helper at `0x4232440`. Its caller operand
  is resolved through the disjoint JSON sibling. This packet leaves
  that helper implementation outside its equality claim.

## Rust object evidence and limits

The offline Linux build used rustc 1.95.0, LLVM 22.1.2, one low-priority
CPU and cached crates. [build.log](build.log) retains its warnings with
the scratch prefix substituted. The probe's old lock lacked the local
`shlex` 1.3.0 dependency required by the current DB crate. The build used
a private copy, updated only that dependency and the corresponding
name disambiguation, then compiled offline with `--locked`. To repeat
that build with the same local sources and crate cache, run

```bash
nice -n 17 bash research/work-items/RE-009-i3910-save34/build.sh
```

[extract.py](extract.py) checks same-object relocation symbol identities
and literal contents in the actual post-ThinLTO Rust objects and emits
ten [compiler signatures](compiler.json). Function names omit unstable
hash suffixes. Source bodies, field kinds and offsets remain exact. For
the 740- and 185-byte functions, range, CFA program, CIE, personality,
LSDA and type entries also agree. The sidecar and exact selector use
the already recorded Rust objects. This packet provides no fresh unwind
comparison for those two. No captured program or linked probe ran.
There is no new data-window, persistence, component or whole-node claim.
