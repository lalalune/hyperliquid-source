# RE-009 #3923 | HashSignatureTracker JSON restore in ABCI

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Reference 435cc5d468 with the adjacent
[JSON restore comparison](../RE-009-i3923-abci-json-restore/).
Static only. No progress gate change.

## Evidence

The [ABCI inventory](../RE-009-node115-abci-inventory-v2/) attributes both
readers by their own type. The [Exchange map](../RE-001-i11362-w01-exchange-json-map-owner/calls.tsv)
and two sequence readers supply independent call sites. Each interval runs
from its indexed .eh_frame FDE start through its exclusive FDE end.

| Reader | Object call in 0x3efb050 | Sequence call | Dispatch table | Visitor vtable |
| --- | --- | --- | --- | --- |
| [0x4000c30,0x40030f2) | 0x3efe187 | 0x3eed4aa in 0x3eed460 | 0x7bfea4 | 0x647fbe0 |
| [0x40fd150,0x40ff612) | 0x3efcdee | 0x3eedd2a in 0x3eedce0 | 0x7c1618 | 0x6481ac0 |

Both vtables point at +24 to 0x4228f10, whose formatter references
`struct HashSignatureTracker` at 0x7c8698. The length diagnostic at
0x647d6f8 points to `struct HashSignatureTracker with 6 elements`.
Field selection goes through [0x41ff1e0](../RE-001-i3925-vaults-relationship-json/).
The compiled jump tables each have **seven** PC32 slots. All seven resolve
to the same instruction offsets as the native tables. The first six arms
correspond to tracker, qrs (alias quorum_l1_hashes), highest_quorum_height,
htm, adu and h. The seventh reaches ignore_value at 0x3ef1b00, e.g. via
0x4000ee0 and the call at 0x4000f4a. See the [advt.adu trace](../RE-017-node115-replay-delay-json-read/)
for the first reader's parent and scalar placement.

## Inference and compiled comparison

[rebuild.py](rebuild.py) specializes the MIT [P05 probe](../RE-001-node115-vendored-p05-json-access/harness/),
retaining the two hash instantiations and the option, pair and vector contexts
for AbciDigest. It adds the field alias and gives only htm a separate version
of P05's map. [height.rs](height.rs) uses the same sorted row and ring model,
omits the auxiliary by-value walk and drops the tree through a transparent
wrapper. The sole unsafe operation destroys the initialized field once.
This models cleanup code generation. The wrapper, exact private types and
threshold are hypotheses. Assigning AbciDigest to the advt path and L1Hash
to the other path is provisional. Swapping those labels preserves both
reader comparisons.

Each build emits two distinct STT_FUNC symbols with identical unrelocated
bodies. Each matches both of the only two 9,410-byte FDEs. Count the two
disjoint native intervals once each, with zero additional helper credit.
Each has **8,810/9,410 raw bytes equal and 8,778/8,778 equal outside RELA**.
Neither body is raw-equal. Only the four-byte fields of 47 PC32, 84 PLT32
and 27 GOTPCREL records per symbol are masked. The verifier checks the
operand inventory against decoded target instructions, resolves GOT entries,
checks callee roles and records the symbol and destination of every field.
It checks six field literals, diagnostic constants, vtable records, both
dispatch tables and the 32-byte CIE, 84-byte FDE and 400-byte LSDA per
reader after placement of frame references.

Forcing inline(never) on Tree::drop retains 9,410 bytes but switches the
three direct calls at +0x15c, +0xd06 and +0x1cd5 to indirect calls. Only
6,879 fixed bytes still agree. The verifier rejects short and long extents,
five fixed-byte changes and a flipped operand at each relocation by
independently re-decoding its destination. [offline.log](offline.log) and
[census.json](census.json) retain both build results, control metrics,
raw target bytes, hashes, relocation fields and helper differences.
[bodies.bin](bodies.bin) contains the unmodified compiled reader bodies.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2).
The original Cargo.lock and vendored dependencies are used offline.
The release profile uses ThinLTO, opt-level 3 and overflow checks.
Each root builds the control and the candidate with -C save-temps and
four jobs, without executing the resulting probes or captured binaries.

```sh
set -eu
d=research/work-items/RE-009-i3923-abci-json-hst
w=$(mktemp -d work/hst.XXXXXX)
for x in a b; do python3 -B "$d/rebuild.py" "$w/$x"; done
python3 -B "$d/verify_hst.py" "$w/a" "$w/b" >"$w/replay"
cmp "$w/replay" "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial recording used the same verifier with --save, followed by
`bash "$d/register.sh"` and `make catalogue` on the unregistered base.

## Remaining gaps

Per reader, 25 of 29 measured helpers agree outside relocation fields.
The 845-byte height tree destructor at 0x392ea10 differs at 14 fixed
bytes. At +0x43 and +0x1f4 the compiler puts mov eax,0 before mov rdi,rbx.
The target reverses those independent moves. Neither difference is masked.
The height map reader 0x3ca5930 spans 1,730 bytes versus 2,186 compiled,
the quorum row drop 0x3d838a0 spans 159 versus 362, and peek_error
0x3ef1a90 spans 102 versus 207. Five further helper bodies are absent
from the measured objects. The imports memcpy and _Unwind_Resume are
bound by symbol only. The read.rs panic location differs at 597:9 versus
570:9. The shared Expected vtable slot at 0x5c4f180 is bound by role.
Nested helper relocations, runtime behavior and whole-ELF identity remain
open. Next compare the height map specialization with the [small-map
reader](../RE-001-node115-foundation-small-map-json-wave4/) at 0x3ca5930.
