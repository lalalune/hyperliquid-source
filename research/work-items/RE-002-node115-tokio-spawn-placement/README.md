# RE-002 #11389. Nine Tokio spawns with six complete placements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates, Tokio 1.53.1.

Can the link fields of the [layout probes](../RE-002-node115-tokio-spawn-cse/),
[plain monitor](../RE-002-node115-tokio-spawn-monitor/) and
[traced worker](../RE-002-node115-tokio-spawn-worker/) be predicted from
other functions? Keep the earlier comparisons and their negative results.
Zero all nine complete .text FDEs in a copy of the authenticated ELF before
resolving any field. Use compiler objects, caller and helper code, ABI data
and the already identified FDE starts and lengths. No prior reference
reports, target body bytes or prior placed pools enter the resolver.
The address and role hypotheses come from the earlier investigations.
The result is a cross-check within this one image.

## Comparison

The [compiler pool](bodies.bin) and [placed pool](placed.bin) use the same
order and offsets. The last three columns count four-byte relocations,
equal bytes after placement and bytes still masked.

| Start | Role or payload | Unplaced | Fields | Placed | Mask |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x15c94a0 | Plain monitor | 426/511 | 21 | 511/511 | 0 |
| 0x15c96a0 | 152 | 436/537 | 25 | 537/537 | 0 |
| 0x15c98c0 | 192 | 436/537 | 25 | 537/537 | 0 |
| 0x15c9d40 | Traced worker | 763/872 | 27 | 864/872 | 8 |
| 0x15ca0b0 | Sampler | 436/537 | 25 | 531/537 | 8 |
| 0x15ca2d0 | Traced monitor | 570/663 | 23 | 663/663 | 0 |
| 0x15ca570 | Crash watcher | 437/537 | 25 | 537/537 | 0 |
| 0x15cac30 | Other 120 | 570/663 | 23 | 663/663 | 0 |
| 0x15caed0 | Sampler | 436/537 | 25 | 531/537 | 8 |

Six complete FDEs improve from 2,875/3,448 to 3,448/3,448 bytes with
zero masks. Across all nine the direct comparison improves from
4,510/5,394 to 5,374/5,394. Before placement all 4,491 literals agree.
The original 903 excluded bytes comprise 219 four-byte fields and
nine three-byte TLS instruction rewrites. The resolver places 213 fields
and all TLS rewrites. All 5,370 bytes outside the six remaining PLT32
fields agree. Four zero bytes within those fields also agree by chance.
**Three functions remain partial.**

## Compiler inputs

[Rebuild](rebuild.py) runs two existing offline builds in independent
temporary directories. Both use rustc 1.95.0, x86-64 Linux, opt-level 3,
checked overflow, ThinLTO and saved compiler output. Rust sources stay
unchanged.

* The 12-unit [layout probe](../RE-002-node115-tokio-spawn-cse/rebuild.py)
  applies LLVM 23.1.5 `opt -passes=early-cse` to the post-ThinLTO
  module. GVN yields identical spawn bodies and fields. The no-op
  control reproduces the original compiler sections. This probe supplies
  the 152, 192 and other 120 rows.
* The 16-unit [worker](../RE-002-node115-tokio-worker-drops/rebuild.py)
  links the post-ThinLTO spawn module and metrics Arc release module with
  `llvm-link --only-needed`, then runs `opt -passes='default<O3>'`.
  `default<O2>` agrees. This supplies both monitors, the measured worker,
  both samplers, the crash watcher and the disjoint 446-byte sibling.
  The 120, 232 and 648 sections also agree with the first probe.
* Both paths use `llc -O3 -filetype=obj -trap-unreachable -no-trap-after-noreturn -x86-relax-relocations=false -relocation-model=pic -function-sections -data-sections`.
  Only after prediction does the checker compare all nine compiler
  sections to their earlier raw pools. This does not identify the
  original optimizer pipeline or establish the application future types.

## Resolution evidence

[Records](records.json) retain each compiler field and symbol, the
individual witness, its domain of addresses, all independent caller
and scheduler chains, and the raw and placed differences. The
`compiler_body_sha256` refers to bodies.bin. The `source_body_sha256`
refers to placed.bin, including any untouched zero fields.

* Each disjoint incoming call identifies a spawn start. Compare the
  446-byte sibling at 0x15c8d30 to its fresh compiler output. Its field
  positions identify shared symbol roles, including TLS context,
  task ID, TryCurrentError, destructor registration, panic and unwind.
  Check the anonymous constants in use order against the format bytes
  and three source Locations. Verify memcpy and unwind against the
  ELF imports and PLT. For PC-relative references use S + A - P.
  For GOTTPOFF take the signed TP displacement from the sibling and
  perform the ABI initial-exec to local-exec rewrite from the compiler
  register encoding.
* Scan complete multi-thread allocator FDEs of 606, 665 or 774 bytes.
  Follow the table loaded by LEA, then the poll and try_read_output
  thunks at +0 and +24. Match the current-thread spawn through its
  constructor and both the Core::poll and try_read_output destinations.
  Both schedulers must agree on memcpy sizes where present. The
  [worker poll identities](../RE-001-node115-foundation-worker/) separate
  the 665-byte pair. Of two 774-byte candidates only one leads to the
  traced monitor. The monitor caller is 0x15d6730. The other caller
  at 0x15e2510 independently confirms the second 120-byte layout.
* For both monitors, the samplers and the watcher, search complete FDEs
  for the fresh compiler cleanup sections outside their own fields.
  Each has one matching address. For the measured worker, two matching
  94-byte helpers agree on the instrument destructor and Arc GOT slot.
* For 152, 192 and the other 120, follow Core::poll through the stage
  cleanup to the future destructor. The discriminant at 144, 186 or
  112 respectively moves by 16 in the spawn closure. Search all other
  .text FDEs for that access and compare the ordered indirect calls and
  tail jumps. The initial domains have 3, 1 and 2 candidates. Exactly one
  survives in each case. The 152 and 120 callers have separate cleanup
  sections matching the stage destructors outside their call and jump
  operands. The 192 caller initializes [rsp+0x102] and passes rsp+0x48,
  independently giving offset 186. These are placement witnesses only.
  None of those extra helper FDEs is credited as a source match here.

## Residual alternatives

The measured worker's +750 and +823 PLT32 fields each admit both
0x15bd8f0 and 0x15be640. Their 94-byte cleanup sections have the same
compiler shape. Both sampler rows admit either multi-thread allocator
0x16011d0 or 0x1601e80 at +382, and either current-thread wrapper
0x15e64a0 or 0x15e6800 at +407. Each pair shares a 648-byte copy,
Core::poll 0x15fe340 and callback 0x1474520. Do not infer assignments
from section order or select them by reading the held-out operands.
The six compiler fields stay zero. These alternatives, full helper
semantics, unwind data and whole-ELF equivalence remain open.

## Offline replay

Use the [worker prerequisites](../RE-002-node115-tokio-spawn-worker/#offline-replay)
with LLVM 23.1.5 llvm-link present. Set `dir` to the P01 build with
the original lock (signal-hook-registry 1.4.8). From the repository root

```sh
set -eu
here=research/work-items/RE-002-node115-tokio-spawn-placement
(cd "$here" && sha256sum -c MANIFEST.sha256)
python3 -B "$here/rebuild.py" "$dir"
```

[Offline log](offline.log) records two fresh builds. The checker
rejects single-bit mutations at every unmasked byte before and after
placement, omissions of each field, TLS instruction mutations and
an eight-byte shift of every bound symbol occurrence. No captured
executable or compiled probe was run.
