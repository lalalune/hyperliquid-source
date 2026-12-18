# RE-009 #3929: Bridge2 dvs value streams and complete ring subtree

Component: storage / abci. Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `2d65fbbc2`. Static observations and independently authored Rust
composition, conditional on valid materialized storage. No target execution.

## New result

`project.rs::dvs_ring` recovers the complete ring-arm subtree at `[8,4]`.
The previously unimplemented value helper `0x44e9bc0` visits value offsets
`+0x10`, `+0`, `+8`, in that order. Its first child is optional canonical Time;
the next two are unchanged qwords. The collection folds every value into the
same three-child subtree, not into separate rows. The 56-byte record layout
is a 20-byte key, four padding bytes, then the 32-byte value.

| Full root path | Preimage in traversal order |
| --- | --- |
| `[8,4,0]` | Each record's first 20 key bytes |
| `[8,4,1,0,0]` | Present Time values only: signed Unix seconds LE64, fraction LE32 |
| `[8,4,1,0,1]` | LE64 0 for absent Time, LE64 1 for present Time, per record |
| `[8,4,1,1]` | Record bytes `[24,32)` concatenated |
| `[8,4,1,2]` | Record bytes `[32,40)` concatenated |
| `[8,4,2]` | One LE64 collection count, after keys and values |

The Time presence predicate reads the **entire date dword** at record +40:
zero means absent. The payload starts at that same address; it is not an
extra option tag followed by a date. Absent records do not read their seconds
or fraction. Present records use the existing MIT `PackedDateTime` conversion.
For present Time, date low bits are excluded from its preimage; padding and
absent payload bytes are also excluded. Changing a zero date to nonzero still
changes presence.
An empty collection has only child 2. A nonempty all-absent collection retains
the option tag child but omits its Time child. Original child indexes survive
these omissions. The output is the existing `ReductionNode`, its encoding and
BLAKE3 digest; it is not a new checkpoint format or a checkpoint decoder.

## Native evidence and dependency closure

`native.json` records original ELF VAs, actual unwind-index/FDE bounds and
raw bytes. `observations.txt` retains Capstone instructions with bytes and no
trailing spaces. No operand masks or native-byte equality claim.

- Named Bridge2 serializer `0x5afbbd2..0x5afbc02` loads `dvs` at `0x93e530`
  and Bridge2 +0x180, then calls `0x4da96b0`. Root caller
  `0x44e70fb..0x44e7116` uses the same field for its fifth descriptor,
  `0x648c9f8`; relocation +0x18 reaches `0x3c589e0`. The enclosing Bridge2
  slot 8 join is the existing bridge-scalars packet's result, not new credit.
- Root visitor `0x3c589e0` allocates two descriptor lists using source count
  +0x18, rejects 16*count overflow/oversize, then chooses ring/tree storage
  using word 0 == `0x8000000000000000`. In the ring arm it subtracts capacity
  from head once when head >= capacity, splits at capacity, and visits the
  suffix before the wrapped prefix. The key descriptor is `0x6476f08`, the
  value descriptor `0x6477480`, and row stride/value offset are 56/24.
  At `0x3c58ce0` the key list, value list and singleton count list enter
  `0x41adc70`. The allocation and unwind implementation is outside the claim.
- The complete checkpoint wrapper `0x4da96b0..0x4da978b` independently builds
  the same ring spans. Writer `0x52afc74..0x52afd0c` advances by 56, returns
  value at +24, and swaps to the second span after the first is exhausted.
  The distinct tree calls (`0x37c3db0` root, `0x51356d0` checkpoint) are
  observed boundaries, not equated here. Named value fields and decode
  defaults remain unresolved; only the materialized value offsets are named.
- Complete value constructor `0x44e9b60` allocates three sentinel children.
  Complete visitor `0x44e9bc0..0x44e9c46` binds the first to `0x4513370`
  and the other two to `0x14199b0`, passing three singleton lists to the
  complete three-child runner `0x41adc70`. Its loops reuse child addresses
  0, 24 and 48 and stop on status !=4. The map constructor `0x3c4d910`
  likewise initializes three sentinel children.
- Complete optional visitor `0x4513370..0x45133e2` branches on date == 0.
  Its present descriptor reaches `0x3d5e950`, then `0x141b1e0` via the GOT;
  absence supplies an empty first list. Relocated descriptor pairs select
  constants LE64(1) at `0x459280` and LE64(0) at `0x459348`. Both use the
  qword appender. The complete two-child runner and optional constructor
  are retained, along with complete Time/qword/20-byte appenders. Their
  inline writes require capacity strictly greater than the appended width;
  exact-fit fallback/allocator identity remains a dependency boundary.
- Selected reducer spans in `0x141a250` retain the leaf finalization and
  skip-sentinel indexing behavior. Time arithmetic, BLAKE3 and reduction
  encoding reuse existing licensed Rust; `source-hashes.json` pins these
  files and the independent Python hash/tree oracle.

## Prior coverage and scope choice

Consulted current scope/tasks, catalogue seed-candidates (no inferred address
seeds), FDEs, root caller paths, bridge-scalars/dvp-fold packets, scheduled-cancel
optional Time proof, tracker-map traversal and `git log --all`. Prior worker48
commits `c6364eedb` and `6853a7ce2` remain on preserved branches; the latter's
complete dvp packet is not in baseline main. No file from those commits is
used or modified. Searches for `0x44e9bc0` and `0x3c589e0` found no existing
semantic helper implementation. Prior generic Time/map work is dependency
evidence, not new coverage. This directory is the only authored change.

## Reproduce and results

From repository root, offline, without arguments or tracked-file writes:

```sh
python3 -B research/work-items/RE-009-i3929-integration-leaves-dvs-value-streams/replay.py
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU binutils 2.42 and rustc
1.95.0. Replay verifies the target digest, extraction records, FDE bounds,
17 descriptor/constant relocations and caller joins over 20 FDE-contained
windows (3,563 bytes), and rejects 60 changed-byte controls.
It builds the real `node115-abci` crate offline/locked with two jobs and
compiles the new Rust helper twice (opt-level 0 and 2), using ignored
`work/worker48-round7/dvs`. Only authored Rust/Python executes. Optional
`--capture` regenerates this packet's static records and is not normal replay.

`offline-log.txt` contains actual results: 550 full encoded-subtree/digest
comparisons against independent Python at both optimization levels, three
invalid harness-domain rejections, empty/full/wrapped rings, heads in both
capacity intervals, absent/mixed/present Time, BCE/leap/century/packed-year
boundaries, fraction preservation, and BLAKE3 block/chunk lengths. Controls
poison padding and absent Time payloads; selected field, ring-order, sorting,
and omitted-child substitutions must change the result. The generated hashes
are synthetic references, not captured target outputs. Bounds rejection is a
harness contract, not claimed native corrupt-memory validation.

`make doctor verify` passed (logs in `work/worker48-round7/doctor-verify.log`).
Additional validation and precommit main refresh are recorded in validation.txt.
Full suite/catalogue checks remain the coordinator's responsibility.

## Remaining gaps

Assumes valid materialized ring storage, fresh destination children, successful
preceding visits/allocation/appends/finalization and no concurrent mutation.
No native ABI, compiled-code identity, unwinding or whole-ELF equivalence is
claimed. The engine has no materialized target dvs field; changing its sample
leaf would alter local roots without establishing native checkpoint parity,
so engine.rs is unchanged. Real H/H+1 replay, field decoding/defaults, other
Bridge2 fields and full state-root parity remain open. No gate change.
Next: join both tree iterators and the named dvs value writer/decoder to this
materialized value composition.
