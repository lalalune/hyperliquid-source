# RE-009 #3910 · Two clocks called from Storage

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a static comparison of two existing Foundation dependency windows.
Neither the node nor the comparison executables ran.

| Complete FDE, exclusive end | Function | Incoming Storage calls | Prior raw | Prior masked | Predicted raw | Remaining masks |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x1629690..0x1629795` | Chrono `Utc::now` | 5 | 237/261 | 24 B | 261/261 | 0 |
| `0x5c842e0..0x5c843a9` | std Unix `Timespec::now` | 15 | 149/201 | 64 B | 201/201 | 0 |

The gain is 76 equal bytes and 88 fewer masked bytes. The original Chrono
compiler section had nine four-byte fields. Earlier comparisons had placed
three of them. This replay independently places all nine and the sixteen
std fields. `placed.bin` holds UTC followed by Timespec, 462 bytes total.
`fields.tsv` lists each offset, ELF type, role, operand and resolved target.
`records.json` includes all current incoming Storage sites, candidates, data
fixups, frame comparisons, rejected alternatives and prior comparisons.
Both original IDs, dependency owners and the full prior candidate chains
are preserved. This changes no function denominator or Storage ownership.

## How the placement is constrained

`capture.py` reads Linux ET_REL sections from the Rust builds, follows
their relocations and verifies the targets again in the real linked
programs. `compiler.json` records each build's 11 relevant functions,
nine data roles, literal order, actual linked addresses, frame details and
input hashes. The two Chrono releases produce identical UTC source-file
hashes and identical root compiler sections. Their formatter helpers differ.

`predict.py` verifies the node digest, replaces both complete text ranges
together before analysis and repeats the calculation for fills `00` and
`cc`. Its read guard also rejects overlaps. Known boundaries, surrounding
code, FDEs, immutable data, imports and dynamic relocation records remain
available. The prediction uses no candidate registry, incoming call sites
or prior root comparison. The original bodies are opened for the final
comparison only. This is a reproducible holdout on known windows. Earlier
experiments, including the failed formatter below, informed the hypothesis.

* Match disjoint helpers by complete FDE size and compiler text outside
  their typed relocation fields. The unique 198-byte `sub_timespec` at
  `0x5c84210` ends at `0x5c842d6`. Its next text section in the same
  object, aligned to 16 bytes, independently predicts `0x5c842e0` for
  the UTC call into the other hidden body. The other code targets use
  direct or GOT references. Dynamic symbols identify `clock_gettime`,
  `__errno_location` and the `_Unwind_Resume` PLT entry.
* The six-byte I/O formatter thunk has 124 shape matches. Its GOT
  reference to the unique Repr formatter leaves one, `0x5ca5610`.
  The drop function at `0x5c74b90` and this thunk identify the complete
  I/O vtable at `0x64c3270` among 1,400 aligned raw matches via the
  separate relative fixups. The unwrap message occurs 96 times. Five
  neighboring anonymous literal sections of the Rust 1.95.0 libstd
  archive form one 202-byte run, placing the message at `0x949294`.
* The 293-byte Chrono 0.4.41 build's `SystemTimeError` formatter has
  27 shape matches. Two reference the right type name. Only `0x1629420`
  references the unique compiler literal run containing the type name,
  `UTC` and the epoch error. Its relative fixup identifies the table at
  `0x6405540` among 420 raw matches. The independent compiler data order
  predicts that same table immediately before the two `utc.rs` source
  records at `0x6405560` and `0x6405578`. Each source record must match
  the file path, length, line, column and pointer relocation. Independent
  `format/parse.rs`, `naive/date/mod.rs` and `offset/fixed.rs` strings
  corroborate the vendored Chrono path used for compiler remapping.
* Write only displacements with a matching ET_REL field, admissible kind,
  zero original field and addend −4. Check both filled images give the
  same result, then use the repository byte comparator with an empty
  relocation list. The separate caller check rereads the twenty Storage
  edges from `RE-009-i3910-storage-integration/edges.tsv` and verifies the
  instructions and resolved destinations in the authenticated image.

## Negative evidence and limits

The first formatter choice, based on the sole 279-byte match from the
0.4.38 probe at `0x2e583a0`, yields a real table at `0x6453e40`. Both
its referenced type string and table placement fail the independent
ordering constraints. Using it changes UTC bytes `+0xe0` and `+0xe1`.
The verifier also rejects all 462 individual one-bit mutations, 50
signed one-byte destination shifts, two truncations and two shifted bodies.

The full links match the recorded CIE, CFA and LSDA fingerprints for
both clocks. Deleting only the RFC3339 parse from the probe preserves
code and data but adds four trailing `DW_CFA_nop` bytes to the UTC CFA
program in both versions. `compact.json` preserves this control.
These checks concern the specified frame properties. They establish
neither raw unwind-section equality nor a unique Chrono version, full
node build graph, transitive helper reconstruction or runtime behavior.
Only the two clock bodies receive zero-mask comparisons.

## Replay

From the repository root with the authenticated artifact at
`artifacts/node/115/hl-node` and Python 3.12, the saved replay needs no
Rust compilation. The predictor can be run independently.

```sh
p=research/work-items/RE-009-i3910-time35
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/SOURCES.sha256"
python3 -B "$p/predict.py"
python3 -B "$p/verify.py"
```

The optional `--proposal PATH` check validates the two handoff rows as
well. The verifier accepts the recorded prior candidates or the exact
proposed replacements. `TIME35_REPO` can point to a separate checkout
when running the packet outside the work tree. `replay.log` and
`linux.log` preserve the local and Linux results.

For fresh compiler comparisons use x86-64 Linux, Rust 1.95.0 toolchain via rustup
(Rust commit `59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2),
the native jemalloc build tools, GNU binutils and both locked Cargo graphs
already cached offline, including exactly one extracted registry directory
for each Chrono release. The two build directories must be new.

```sh
mkdir -p work
bash "$p/build.sh" work/clock-full
python3 -B "$p/capture.py" work/clock-full
bash "$p/build.sh" work/clock-compact compact
python3 -B "$p/capture.py" work/clock-compact --compact
python3 -B "$p/verify.py"
```

The original runs in `build.log` and `compact.log` used cached dependencies
and directory names `parse` and `compact`. Fresh replay isolates each
target directory. The portable comparison checks section bytes, typed
fields, data, order, locks and frame properties. Object names, link
addresses and final executable digests can depend on build paths. The
probe uses the published Chrono and Rust sources with their accompanying
license notices. Its dependencies and retention calls are experimental
inputs for this comparison only.
