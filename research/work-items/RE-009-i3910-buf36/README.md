# RE-009 · #3910 · Four buffered-file destructor dependencies

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `a0f078a4c5e002326e0258e0bcdb8ca86e56c232` with
the in-progress Storage placements. All observations are static.
No captured executable or probe ran.

## Result and scope

Predict the 17 ELF references in each of four existing Foundation /
rust-std registrations while their bodies and unwind records are hidden.
The four placements add **166 equal instruction bytes** across the
same 1,848 bytes. They resolve 42 prior four-byte fields. Two bytes
within those fields already agreed. There is no additional Storage
ownership, data registration, function extent or milestone claim.

| Address | Storage calls | Compiler raw | Prior raw | Placed raw | Prior mask bytes | Error drop | WriteZero |
|---|---:|---:|---:|---:|---:|---|---|
| `0x2337a10` | 8 | 414 | 414 | 482 | 68 | `0x2308f50` | `0x642d4a8` |
| `0x41d42a0` | 6 | 414 | 466 | 482 | 16 | `0x41c6ff0` | `0x64820e0` |
| `0x4779700` | 5 | 374 | 374 | 442 | 68 | `0x4779250` | `0x6496c78` |
| `0x582c410` | 10 | 389 | 428 | 442 | 16 | `0x57e1970` | `0x64b0ba0` |
| Total | 29 | 1,591 | 1,682 | 1,848 | 168 | | |

[Storage edges](storage.tsv) reconstruct 28 calls at +22 in the
103-byte release and one at +89 in the 370-byte slot, using the
[route release](../RE-009-i3910-route-drops/writer.json) compiler
sections. They reproduce the dependency rows of the Storage integration
list exactly. The broader decoded search finds 56 indexed incoming
references. The 27 other references receive no additional attribution.

## Evidence for the destinations

[probe.rs](probe.rs) releases a real Rust `BufWriter<File>` with the
[ABI model](../RE-009-i3910-arguments-proof/allocator.rs). Rust 1.95.0
ThinLTO at levels 2 and 3 with overflow checks and 16 codegen units
reproduces both original census sections, including all zeroed ET_REL
fields and their offsets, kinds and addends. The 482-byte version
passes an address to the Error destructor. Its 442-byte sibling
passes the value directly and uses a tail jump for the second release.
The nonempty flush path loads the file descriptor from +28 and calls
`write`. It recognizes errno 4 and retains a separate WriteZero path.
These observations support a buffered file sink. The concrete Rust
type in the original build and the full original linker inputs remain
unproven.

[predict.py](predict.py) runs twice using the [outside view](outside.py).
The program hides all four text extents through alignment, frame index
rows, FDEs and LSDAs. Only exterior FDEs, the ELF loader records and
separately built probes supply placements. The next exterior text
start distinguishes the two compiler lengths. All 68 operands are
computed as S + A − P with A equal to −4 before the comparison code
can read the four measured bodies or the old proposals.

* The loader supplies the three imported GOT slots and the unwind PLT.
  Complete external runtime signatures check the allocator, cleanup
  panic and personality. The two independently matched 348-byte
  [snapshot writers](../RE-009-i3910-upper-root-drops/) agree on the
  slice failure and guard slots. All nine visible users of the unique
  bufwriter.rs 211/29 location also name just one of 14 equivalent
  slice/index.rs 1020/51 descriptors.
* The two 482-byte writers each have a distinct 348-byte neighbor in
  both aligned text and FDE order. Each pair shares its writer's
  Error drop and message. The neighboring writers at `0x23378b0` and
  `0x41d4490` independently expose those two assignments.
* The loader identifies ten copies of the WriteZero message with a
  33-byte string and error kind 23. Two have no surviving direct user.
  For those two descriptors a pointer within 72 bytes names the
  function immediately preceding a matched Error destructor. The
  same relation is independently observed on two visible writers.
  The descriptor at `0x6496c78` has three neighboring pointers at
  −72, −40 and −32 to the three functions immediately preceding
  `0x4779250`. For `0x64b0ba0` two slots at +24 and +176 both name
  `0x57e1950`, just before `0x57e1970`. The independent text and FDE
  checks below agree. No ordering of the unused messages selects a pair.
* Against 77 value-ABI and 34 pointer-ABI Rust Error destructors, the
  nearest **caller of the appropriate helper type** in code and FDE
  order must agree in both orders and with the distinct external
  observations above. The witnesses for the short writers are
  `0x4779470` and `0x5829420`. Every helper passes a full comparison
  including all five external links. A separate visible 442-byte writer
  at `0x16fc520` passes the caller check despite having a closer wrong
  helper. Proximity alone is unreliable. On withholding each outside
  caller in turn, both orderings agree on a wrong destination for
  33 of 3,060 value-ABI pairs and 59 of 1,467 pointer-ABI pairs.
  [prediction.json](prediction.json) preserves the disagreement counts,
  addresses and independent observations.

The [raw comparisons](comparison.json) retain the two original censuses
and the two later peer placements through [previous.json](previous.json).
[proposal.py](proposal.py) emits replacements with complete prior
candidates, unchanged IDs, endpoints, digest and ownership. [policy.py](policy.py)
scans the live inline records and every code shard for conflicts, tests
both existing census prefixes, and rejects 24 mutations. It writes no
registry.

## Exceptions and rejected alternatives

The neighboring FDEs predict 80, 80, 88 and 84 bytes in address order.
The compiler CFI is unchanged apart from terminal DW_CFA_nop padding
and linked length, CIE, PC and LSDA fields. All 32 search bytes, 332
FDE bytes and 208 LSDA bytes agree. Each LSDA has seven call-site
entries. The CIE's personality slot is checked separately. No unwind
or constant ownership changes are proposed.

[controls.json](controls.json) retains 528 competing assignments
across the 111 Error helpers, ten messages and 14 location descriptors.
Also rejected are 14,784 individual instruction bit flips, 572 metadata
byte changes, 136 shifted operands, 68 changed reference destinations,
crossed copies, truncated and shifted windows, altered wrapper calls
and corrupted exterior inputs.

**Independent placement and direct compiler comparison have different
results.** The unchanged [reference verifier](../RE-009-i3910-storage-reference-check/)
checks [records.json](records.json) from complete, separate compiler
profiles. Both 442-byte records pass all 17 fields. Each 482-byte
record has 12 matching references. Its level-2 profile emits a
207-byte Error drop at fields 189 and 360 and a 178-byte slice
failure at fields 399, 422 and 440. The node uses 209 and 200 bytes,
respectively. The level-3 probe independently emits those helper
shapes. Its 209-byte pointer ABI Error destructor has exactly the
same Rust symbol as the level-2 helper. The held-out calculation
establishes the assigned by-address helper independently of that
profile discrepancy. The ordinary direct comparison therefore stays
at **58/68**. The extra flush entry in a third build also gives only
a 31-byte destructor. A single build matching both longer callers and
their complete helper graphs remains open. These four raw placements
are independent linker reconstructions, with no global link or
runtime behavior claim.

## Replay

Run from the checkout root with Python 3.12, pyelftools and Capstone.
The optional Linux x86-64 rebuild uses installed rustc 1.95.0 only.
The no-output linker keeps the experiment at post-ThinLTO ET_REL
objects. It computes no final executable.

~~~sh
p=research/work-items/RE-009-i3910-buf36
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/proposal.py" > /tmp/buf36-proposal.json
bash "$p/replay.sh"
nice -n17 bash "$p/replay.sh" --rebuild
~~~

[BUILD.sha256](BUILD.sha256) and [INPUTS.sha256](INPUTS.sha256)
pin the adapter, source packets and verifier inputs. See
[build.log](build.log), [objects.log](objects.log),
[prediction.log](prediction.log), [references.log](references.log),
[offline.log](offline.log) and [policy.log](policy.log).

[rebuild.log](rebuild.log) records a complete Linux rebuild and replay
on one CPU. The private checkout for this run used the pinned Storage
integration table and reference verifier in place of older local copies.
The first overlay used external links for 20 registry shards. The policy
check rejected those links. The successful run keeps the same shard
contents inside the private checkout. The local policy check separately
used the complete in-progress registry.
