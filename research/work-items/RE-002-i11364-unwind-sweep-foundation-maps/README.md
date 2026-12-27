# RE-002 #11364 and RE-001 #3906 · Foundation map and lock unwind records

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static data only. Which ungraded [Foundation frames](../RE-001-node115-foundation-binary-inventory/unwind.tsv)
can we recover directly from compiler output?

[Results](results.tsv) covers 101 complete FDEs and 126,607 bytes of code.
99 agree on range, CFA, CIE, personality, LSDA and type references. Two
136-byte SeqMap Debug callers, `0x2a8d450` and `0x4e39300`, agree after
trimming trailing DW_CFA_nop padding only. They remain marked `padding`.
Each [compiler record](records.json) retains the entire raw body, relocation
positions and kinds, Rust symbol, source probe and normalized unwind fields.

| Probe group | Equal | Padding |
| --- | ---: | ---: |
| L1Map from_iter | 27 | 0 |
| Entry layouts | 17 | 0 |
| Tree demotion and lookup | 17 | 0 |
| Owned, shared and result lock probes | 33 | 0 |
| SeqMap Debug | 4 | 2 |
| [BugAlertAck reader](../RE-001-i3906-bug-alert-reader/README.md) | 1 | 0 |

The [build](build.sh) uses Rust 1.95.0 and existing MIT probes, including
their jemalloc dependencies and their original compiler settings. The first
map-helpers build failed under --locked after dependencies changed. Building
the base crate under its own lock with release ThinLTO retained the bitcode
needed by the two map probes. The lock probes copy lock_id.rs, so we also
supply its held submodule in scratch space. No captured code runs.

[Replay](replay.py) joins complete compiled symbols to the inventory by
extent and code bytes. Only 767 PC32, 804 PLT32, 1,217 GOTPCREL and
239 GOTTPOFF fields are excluded from the code comparison. TLS opcode
changes must satisfy the register-preserving ABI rule. The reader uses
the raw object export of its own packet. A compiled symbol may explain
several functions with the same body outside those fields. The existing
unwind comparator resolves personality and type slots, removes link
addresses and compares the remaining record fields. The ledger digest
is derived from the compiler record. No function address alone supplies
a verdict.

Run from the repository root with Python 3 and the Rust dependencies cached.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-maps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B tools/run_tests.py --only tests/test_foundation_map_unwind_115.py
out=$(mktemp -d work/frames.XXXXXXXX)
bash "$p/build.sh" "$out"
python3 -B "$p/replay.py" --objects "$out"
```

The [offline run](offline.log) includes controls for mutated text, short
extents, missing rows, changed TLS registers and corrupt CFA, CIE or LSDA
with a recomputed digest. This ledger makes no claim about relocated
destinations, unique owner, original monomorphization, global layout or
component identity. The two padding differences still need a matching
object layout. No gate changes.
