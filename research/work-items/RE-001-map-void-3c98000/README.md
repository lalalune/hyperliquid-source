# RE-001 #3906 · What happens on the first key in two JSON map readers?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 092280470f, including RE-002-node115-elf-json-small-map,
RE-001-map-reader-3caa540 and RE-001-map-row-variants-3cbae00. These are
two of the open readers in RE-001-node115-foundation-small-map-json-wave4.
Static analysis and independently compiled Rust only. No gate request.

## Evidence

ELF virtual addresses below use half-open ranges decoded from .eh_frame.
Each incoming site has an E8 displacement to the given start.

| Reader | Incoming call sites | Raw equal | Fields | Equal outside fields | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| [0x3c98000, 0x3c987e0) | 0x4035b04, 0x4035e65 | 1861/2016 | 43 | 1844/1844 | 92 |
| [0x3cb0dd0, 0x3cb1508) | 0x411e870, 0x411ec0f | 1713/1848 | 38 | 1696/1696 | 80 |

At 0x3cb0dd0+0x1eb the object path tests for a key through 0x3f479f0.
If present, +0x251 calls 0x430a870 and +0x256 takes RAX as the error.
The empty branch at +0x327 writes zero capacity, pointer 1 and zero indices.
The other reader calls 0x3752080 at +0x204. That visitor calls the same
key test at +0x1b, calls 0x430a870 at +0x39 on presence and writes an
error at +0x3e. Its empty branch sets pointer 8, calls 0x456b8d0, and
the unwind path at +0xe5 scales capacity by 8 then by 9 for deallocation.
The sequence paths call 0x3f74860 and 0x3f62340 respectively. Both reach
0x430a870 at offsets +0x11e and +0x101. That function checks for a quote
or opening brace and calls 0x3fb6840 or 0x3f7e790.

## Implementation and comparison

An uninhabited enum key models the lack of a successful first-key return.
The two row layouts use [u64; 9] and unit values. Empty objects and arrays
produce empty maps in the model. A present key fails before a value can
be inserted. The exact private types and error wording are unknown. Six
ordinary readers in models.rs influence inlining. Without those readers,
the 16-unit probe gave 2218 and 1798 bytes. With them, 16 units matched
both code extents but added four trailing zero CFI bytes to the wide
reader. Eight units reproduce both code and CFI lengths.

Two builds must reproduce the same complete STT_FUNC bodies and records.
bodies.bin holds the unplaced code. census.json records each target and
source hash, each actual relocation, the resolved references, switch
tables, panic locations and helper comparisons. Only four bytes at each
R_X86_64_PC32, PLT32 or GOTPCREL field are excluded from code equality.
The comparator checks the visitor vtable layout, null drop slot, formatter
at 0x36cce90 and its expecting literal, switch destinations, the wide
reader's duplicate-key literal and the resolved call edges. The FDE check
skips the CIE delta, initial PC and LSDA pointer. The CFI and complete
object LSDA bytes agree. One read.rs panic site has line 570 in the target
and 597 in the build. The file suffix and column agree.

Each non-field byte is flipped separately. Each field's low bit is flipped
against the recorded destination check. One-byte shorter and longer inputs
fail. The u16 controls change the key and must fail against both extents.
tests.rs runs synthetic empty, malformed, nonempty and trailing-input cases
on the Rust model with the system allocator. The compile-only object probe
uses the RE-002 allocator harness and is never run.

## Reproduce

From the repository root with rustc 1.95.0, Python 3.12 and pyelftools 0.33,
use three fresh directories. The script copies the existing vendored,
locked RE-002 build, adds the model, compiles with ThinLTO and saves objects.

```sh
p=research/work-items/RE-001-map-void-3c98000
bash "$p/build.sh" i10n
bash "$p/build.sh" i10o
bash "$p/build.sh" i10p control.rs
python3 -B "$p/census.py" work/i10n work/i10o work/i10p
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3752080 --stop-address=0x375217d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x430a870 --stop-address=0x430a994 artifacts/node/115/hl-node
```

Append --write to regenerate census.json and bodies.bin. offline.log records
the original checks. register.py applies the delta once to fp-foundation.
The two windows are relocation-qualified, 3574/3864 raw, 3540/3540 outside
81 fields. The helper matches are by role and receive no credit. They do
not establish the complete linked callees, full vtables, CIE, final data
placement or whole-node identity. In particular 0x3752080, the enum decoder,
both sequence helpers and the result drops remain open. Next compare the
enum decoder's variant error paths and the two sequence helpers.
