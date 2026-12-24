# RE-001 · #3929 · Startup parser ownership through the two cleanup calls

Node runtime, Linux x86-64 node #115. The authenticated
`artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `979e2fa219541d989738686f494d3d5c00d0d557`.
The prior record remained unchanged through
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. MIT. Static observations
and an independently authored Rust shape experiment.

The [earlier wrapper](../RE-012-node115-cli-structopt-derive/README.md)
had 11 of 13 operands resolved. Both calls at offsets 265 and 330
(displacement fields, decimal) went to a different compiled destructor.
The [executor handoff](../RE-001-node115-i3929-a/README.md) left cleanup
on selection failure open. This packet follows the actual relocation
targets from one fresh wrapper through the recursive parser destructor,
then compares the exception records and the two parent continuations.
The old build and its two failures stand.

## Evidence

Linked ELF virtual addresses, exclusive ends. Subtract `0x1000` for
`.text` and `.plt` file offsets. Exception tables, frame records and
`.rodata` have identical VA and file offset. The verifier checks the
header entry, encoded FDE range, CIE reference and any LSDA pointer for
each frame. `records.json` retains both byte strings, all operand fields,
target slot resolutions, raw counts, decoded call-site rows and selected
instruction spans. `offline.log` records the replay.

| Target frame | Object bytes equal before placement | Four-byte text fields | FDE bytes equal before placement | LSDA bytes equal |
| --- | ---: | ---: | ---: | ---: |
| Wrapper `0x2b7b640..0x2b7b79c` | 296/348 | 13 | 53/64 | 40/40 |
| Parser drop `0x2ab8cc0..0x2ab8d7a` | 148/186 | 10 | 53/64 | 32/32 |
| Child box drop `0x2ac00e0..0x2ac0136` | 66/86 | 5 | 37/48 | 12/12 |
| Table drop `0x2a03250..0x2a033cd` | 365/381 | 4 | 93/100 | No LSDA |

The object text has 875/1,001 raw-equal bytes. All 873 bytes outside
the 32 RELA fields agree. The verifier evaluates signed PC32, PLT32 and
GOTPCREL displacements from object symbol, addend and prescribed target
placement. The 32 four-byte fields also agree under that assignment.
The wrapper's two actual PLT32 symbols both resolve to the 186-byte
object body. That body calls the table drop, itself, and the child box
drop. The child box calls back to the very same parser drop. These six
edges resolve by object definition and body. External names for the
builder, parser and selector express callback boundaries. Their slot
identities are checked against the target. Their bodies and the allocator
are outside this build. The seven name bytes agree, while the probe uses
a writable static to preserve two literal loads. The target is read-only.

All four FDEs agree after placing their backward CIE reference (offset 4)
and start displacement (8), and the three LSDA displacements (17).
All these fields are four bytes wide. The two distinct CIEs have 52/56
raw-equal bytes. The sole CIE placement is the four-byte indirect
personality-slot displacement at 19 in `0x103d604`. The target slot
`0x64efa28` resolves to `0x5cad7b0`. The object's double reference names
`rust_eh_personality`. Personality implementation identity is open.
The three LSDA extents end at the next indexed LSDA and agree in all 84
bytes without masks, including action bytes and padding. No CFI or code
range bytes were suppressed.

## Observations about ownership

* At `0x2b7b73f` the selector receives the 80-byte snapshot at
  `rsp+0x50`. Both the normal drop at `0x2b7b748` and the cleanup at
  `0x2b7b789` receive the original at `rsp`. The selector's LSDA entry
  lands at `0x2b7b783`. The normal drop precedes the 152-byte result
  copy, and its LSDA entry has no landing pad. The exceptional drop has
  an action-bearing landing at `0x2b7b796` calling via `0x64df4c0`.
* The parallel inlined path at `0x2ae437a` selects from `rsp+0x380`
  and drops `rsp+0x50` at `0x2ae4385` or `0x2ae6689`. The config
  call's LSDA row lands at `0x2ae6680`. After that drop returns,
  `0x2ae668e` jumps to `0x2ae6cc8`. The ordinary drop's own unwind instead
  lands at `0x2ae6974`, bypassing a second drop. The exceptional drop's
  action-bearing site lands at `0x2ae6693` via the same cleanup panic slot.
* Both `0x564ce57` (select command) and `0x564cef7` (missing command)
  have local landing `0x564cf0d`. The doubled saved length is zero
  exactly at 0 or `2^63` modulo `2^64`. Otherwise `0x564cf25` calls the
  release slot with R12, R15 and zero before resuming. This temporary
  allocation is distinct from the parser snapshot under normal ownership.
* When unwinding through the wrapper call at `0x2cde533`, its caller
  lands at `0x2ce072b`. The writes there and at the two inlined
  continuations above clear word `+0x218`, set byte `+0x21a` to 2,
  then transfer to `0x63f0a50` bound to `_Unwind_Resume`. The former
  base is R13 and the inlined base is RBX. Equal offsets and values
  do not establish object identity across executions.

Inference under disjoint output and input storage, ABI preservation,
well-formed owned objects and ordinary cleanup returns follows from
these calls. The parser snapshot borrows the allocations while selecting.
Only the original parser object is dropped on either alternative. Its
table at +24 is released first, the child pointer at +72 is then read,
and a non-null child has its name released if allocated and its nested
parser at +24 recursively dropped before the 104-byte box release.
The optional usage string at +0 is last despite its lower physical
offset. Its zero and minimum signed capacity bypass deallocation. The
drop order follows Rust declaration order in the probe. This says
nothing about recovery from invalid pointers, malicious aliases or
a helper returning after a terminal panic call.

## Reproduce and controls

From the repository root with the authenticated FDE index available,
Python 3.12.14, pyelftools 0.33, rustc 1.95.0
(`59807616e`, LLVM 22.1.2), macOS arm64 host with Linux target installed.
The initial static inspection used GNU binutils 2.47.20260726,
`objdump -d -Mintel` with the listed VA limits and `readelf -rW`. Replay uses
only local Python and rustc. It compiles twice with the same source and
different codegen-unit counts, emits objects in temporary directories
under work and never links or executes the capture or probe.

```sh
set -e
p=research/work-items/RE-001-i3929-pair23-A-startup-cleanup
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" > work/i3929-startup-check.log
cmp "$p/offline.log" work/i3929-startup-check.log
```

The script invokes the following from the packet directory with N=4
and N=16 and fresh OUT directories. No Cargo dependency resolution is
involved. Rust types for App, Config, Command and Error model only the
observed storage and tag constraints. Auxiliary uses retain drop code.

```sh
rustc +1.95.0 --edition 2021 --target x86_64-unknown-linux-gnu --crate-type bin \
  -C opt-level=3 -C overflow-checks=yes -C codegen-units="$N" -C lto=thin \
  --emit obj --out-dir "$OUT" startup.rs
```

In the 16-unit control, the wrapper still matches and a 186-byte
matching parser drop exists in another object. Both wrapper calls
actually select a **181-byte** local copy. The verifier rejects its
extent. Its bytes are retained under `control16`. This shows why an
isolated matching body cannot qualify the two caller edges. The script
also rejects shortening each compared record, flipping one bit at
every target byte including displacement fields, and shifting each
placement by eight. Two complete replay runs produced identical records.
The prior wrapper input hash and probe hash are checked or reported.
The coordinator's initial make doctor and make verify passed. No
repository-wide suite, container or runtime acceptance is claimed here.

## Limits and next question

All four text ranges already have separate catalogue comparisons.
No new target extent, gate, historical packet correction or integrated
executable identity is claimed. Codegen-unit choices are experimental.
The inferred cleanup contract does not implement the parser or prove
an exception reaches any site at runtime. Next, rebuild the selector
and parser call boundaries in the same object graph and test whether
their reached bodies retain the established sizes and unwind metadata.
