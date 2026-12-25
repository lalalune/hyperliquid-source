# RE-009 / #3910 · Storage callers of thirteen repeated Rust bodies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF inspection and offline Rust compilation only. No captured code or compiled
driver ran. The baseline is `49bd592fdcd0d9d4d4c80d981ad292c909b182c2`.

| Start | Inferred role | Prior equal | Placed equal | Fields |
|---|---|---:|---:|---:|
| `0x44e5d50` | Static bytes clone | 26 | 30 | 1 |
| `0x5adfc70` | Envelope hash | 216 | 235 | 6 |
| `0x5b222f0` | Archive row drop | 519 | 555 | 20 |
| `0x38ec5b0` | Checkpoint cleanup, second member | 143 | 153 | 8 |
| `0x38ec870` | Checkpoint cleanup, first member | 143 | 153 | 8 |
| `0x38ecfe0` | Checkpoint cleanup, third member | 143 | 153 | 8 |
| `0x4ecdc60` | Error object reference | 8 | 12 | 1 |
| `0x4ecdc90` | Error object reference | 11 | 12 | 1 |
| `0x4ecdd70` | Error cleanup | 69 | 72 | 4 |
| `0x4ece150` | Error cleanup | 69 | 72 | 4 |
| `0x51b3580` | Second checkpoint wrapper, first member | 141 | 153 | 8 |
| `0x51b5bf0` | Second checkpoint wrapper, third member | 149 | 153 | 8 |
| `0x5c3edf0` | MessagePack value write error Display | 21 | 25 | 1 |
| **Total** | | **1,658** | **1,778** | **78** |

All 78 four-byte fields are placed. This removes 312 masked bytes, adds 120 raw
matches and leaves zero masked bytes. The proposals preserve the exact prior rows,
IDs, labels, components and dependencies. No interval is added. `0x18bdbb0` is
outside scope. [comparison.json](comparison.json) rechecks ten incoming calls,
one LEA and seven RELATIVE slots from the Storage ledger. The two direct Storage
calls are `0x5b57860+228` and `+388`. Slot `0x648c7d0` names the clone.
The remaining references are in the dependency traversal. Offsets are decimal
unless prefixed by `0x`.

## What the prediction can see

**Disclosure.** The initial job list displayed historical labels including
destination text for `0x5b222f0`, `0x38ec5b0`, `0x38ec870`, `0x38ecfe0`
and `0x4ecdc90`. The display cut off partway through the `0x51b3580` row.
Prior work also covered adjacent archive helpers. This precludes a claim of
human blinding. No measured body was inspected for the predictions. The
algorithm takes no historical destination, label, linked candidate or prior
comparison as input. The full prior rows are checked after the freeze.

[inputs.py](inputs.py) recovers compiler sections and RELA triples from historical
Rust probes. It checks hashes, four-byte zero placeholders and addends of −4.
[compiler.json](compiler.json) retains the exact unlinked sections and source
record indices. The two TCP and Foundation reference templates agree, as do the
two Node Runtime S153 templates. Those representative types do not identify the
original nominal types. For S153, at +24 and +149 the old filled-in metadata used
GOTPCREL, while the compiler records GOTPCRELX. No instruction is relaxed here.

[verify.py](verify.py) hashes the artifact, overwrites all thirteen entire bodies
at once before creating the analysis image, and removes their FDEs from the search.
[predict.py](predict.py) uses only disjoint code, data and the compiler records,
including the fresh Display object. It places every field as S + A − P.
Both zero and `0xcc` fills reproduce the [frozen predictions](prediction.json),
SHA-256 `0a76852bda620278d7d0d0f2b649fc949daf51b84a39946939a5d5f13b2472e4`.
[prediction.log](prediction.log) preceded [first-comparison.log](first-comparison.log).
The separate Linux [isolation run](isolation.log) lists the only packet and tool
files present. It reproduced the freeze with historical packets, registries,
priors, predictions and comparisons absent.

## Why the placements follow

* **Bytes.** All 55 disjoint copies reference their own unique clone table at
  +22. The one pointer to this clone heads a table whose next four methods have
  extents 120, 153, 3 and 1. Every other clone table fails the raw comparison.
* **Envelope.** Three peers agree on five valid case boundaries. Of aligned
  tables in .rodata only `0x93c73c` produces offsets 20, 166, 84, 125 and 43.
  Of 47 matching 73-byte Once initializers, five lack another direct user or
  RELATIVE slot and share one location at +55. The two methods at +24 and +32
  of each initializer's closure table agree on the field offset at instruction
  +27. Peer agreement selects 192, 176, 208, 160 and 144 at +75, +116, +157,
  +202 and +226 respectively.
* **Archive.** Two disjoint 620-byte wrappers share the 33-byte prefix and
  member offsets 0x330, 0x378 and 0x390 on normal and unwind paths. Both
  identify transaction, receipt and log drops at `0x5b11010`, `0x5b1bfc0`
  and `0x5b4df60` and iterator calls to `0x5254400` and `0x57dcb00`.
  Nested cleanup calls give candidate sets of 7, 2, 4 and 4. Within each set
  exactly one lacks other direct users and RELATIVE slots. These select
  `0x5b15e20`, `0x5b225a0`, `0x5b267d0` and `0x5b185e0` at +41, +53,
  +516 and +531. Both wrappers and a 555-byte peer agree on common library
  calls. The envelope and archive rules assume that the residual copies belong
  to these callers. The scan checks E8/E9 candidates by decoding from disjoint
  FDE starts. Unwind-free code, indirect callers and dynamic reachability
  remain outside this argument.
* **Checkpoint.** GOT calls from `0x518d140` through `0x3915d30` reach
  `0x38c2690`. The output buffer and partial construction paths relate
  `0x38f85e0` and `0x51c3190`, each dropping three 0x908-byte members.
  Tags 26, 27 and 28 lead to three distinct 736-byte readers. Their +718
  cleanup methods align with S153 after omitting two seven-byte sign checks
  for comparison only. The checks occur in a 370-byte child instead. Matching
  four child calls picks `0x38f9130` from eleven 360-byte candidates. The
  second wrapper's unhidden middle member `0x51b2d90` pins `0x51c3960` and
  a second location at +835 in its BTree cleanup. Each of three layouts has
  three copies. Layout, location and member order select one per wrapper.
  The ordinary and unwind edges agree. All 26 unhidden S153 peers agree on the
  other four references.
* **Errors.** The tables at `0x649e4a8` and `0x649e538` share both cleanup
  entries. Each +24 downcast checks a TypeId found by a +56 getter on candidate
  dynamic Error tables. The two tokens yield three and two candidate tables.
  The bracketing reference functions at ±16 agree on the unique interior
  addresses `0x649de50` and `0x649dfb8` using a 120-byte stride. The token
  relation holds for 31 of 44 peers, and the stride for 30 of 34 adjacent
  pairs. Both conditions are required here. Both +16 boxing methods lead to
  the same cleanup, and five disjoint neighboring methods agree on all four
  release fields.
* **MessagePack.** `0x5c3f000+70` takes the formatter address alongside the
  `invalid value write: ` prefix. The depth and unknown-length arms also
  agree with [rmp-serde 1.3.0](../../../src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs#L59).
  [rmp 0.8.14](../../../src/node115-db/vendor/rmp-0.8.14/src/encode/mod.rs#L247)
  writes the unique 48-byte literal at `0x944396`. The fresh
  `ValueWriteError<io::Error>` object retains a losing 21-byte ordinary build
  and a matching 25-byte ThinLTO body, +14 relocation and unwind record.
  The older action-wire template describes a different 48-byte string for
  `VoteGlobalAction::UserCanLiquidate`. Its unlinked bytes coincide exactly.
  This favors separate attribution review. The proposal leaves ownership intact.

## Verification and limits

After the freeze the verifier checks every full FDE extent, every decoded
external field and every raw byte. All thirteen frames match disjoint peer
records for range, CFA, CIE, personality, LSDA and types. Only the formatter
also has a fresh compiler frame comparison. These comparisons give no new
unwind or data windows. They establish neither a full link nor a Storage gate.

The [local](offline.log) and [Linux](boat09.log) replays reject 194 alternate
links, 1,778 single-byte flips and 78 one-byte displacement shifts. The old
masks accept those shifts. Nine further perturbations attack the prediction
inputs. [first-control.log](first-control.log) retains an initial test bug
with local path prefixes removed. A zeroed reference caused a missing TypeId
lookup, so the bracketing control now exercises the spacing rule directly.
[missing-import.log](missing-import.log) records an initial isolated replay
missing the existing reproduce.py import, also with path prefixes removed.
The complete tool set is pinned.

From the repository root with the artifact installed and Capstone 5.0.7,
the following commands replay the packet. The baseline check needs Git history.
The final three commands optionally rebuild the formatter on Linux with the
offline dependency cache used by the account visitor.

```sh
p=research/work-items/RE-009-i3910-twins40
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/baseline.py"
python3 -B "$p/verify.py" --isolated-prediction --export work/twins40-freeze
cmp "$p/prediction.json" work/twins40-freeze/prediction.json
python3 -B "$p/verify.py" --propose work/twins40-proposals.json
bash research/work-items/RE-009-i3910-account-visitor/build.sh work/twins40-account
PYTHONPATH=tools bash "$p/build.sh" work/twins40-account/target/release/deps work/twins40-display
cmp "$p/display.json" work/twins40-display/display.json
```
