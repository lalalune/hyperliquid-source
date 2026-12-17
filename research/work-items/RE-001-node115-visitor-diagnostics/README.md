# RE-001 and RE-002 • Foundation visitor diagnostics

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `e6781453a0da9a2e24fde727423215d506254eea`. Addresses are ELF VAs.

Can all 50 Foundation visitors from [wave 1](../RE-001-node115-first-party-debug-wave1-census/windows.json)
and 30 from [wave 4](../RE-001-node115-first-party-wave4-consolidation/census.json)
be assigned actual compiler strings and linked without reading their native
displacements? Wave 1 used strings of the right length. Some wave 4 symbols
also have unrelated identities. At `0x1500a00` the prior object names a
demangler error, at `0x15609b0` it names Time. The independently compiled
literals are `struct BugAlertAck` and `struct ApiSecrets`, respectively.

## What the code does

[visitors.rs](visitors.rs) implements only the 29 diagnostic descriptions.
Each Rust visitor has a distinct type. Coercion to Serde's `dyn Expected`
produces a 32-byte vtable with a null drop pointer, size 0, alignment 1
and a method pointer at +24. In the 25-byte method, the receiver is unused.
The formatter in RSI supplies the writer and its vtable. The tail jump
dispatches to slot +24 with a constant string and its byte length, passing
back the writer's result. The Rust test checks one write, including with
width and precision supplied, and propagation of a rejected write.

This identifies the emitted `Expected::fmt` specialization with its inlined
`Visitor::expecting`. The visitor objects have no decoded fields. No claims
are made about the layout or decoding of a Time, Signature or other value.

## Placement and cross-references

[rebuild.py](rebuild.py) starts from the two published sets of FDE starts
and descriptions. It takes each literal from the corresponding ET_REL
method's only relocation. The object vtable independently supplies that
method's section, slot and header. All 251 corresponding relative pointers in
`.data.rel.ro` have matching headers and point at whole native FDEs. Each
method is counted once even when several tables refer to it.

1. Locate whole descriptions in `.rodata` excluding longer element-count
   messages, the suffix of a tuple message and extensions of Unvalidated.
   For instance, `struct BucketGuard` is at `0x46484f` and the tuple form at
   `0x7d9ed7`. A suffix match six bytes into the latter would be wrong.
   Singletons are shared. For three-copy labels the assignment hypothesis
   is ascending function VA to ascending literal VA for each label.
2. Time has five bodies and two literals. The first literal immediately
   precedes the ApiSecrets label. The second immediately precedes
   `BBidAAsk`. The methods at `0x1560990` and `0x3d52940` are immediately
   followed at the next 32-byte boundary by the corresponding ApiSecrets
   method and a side parser referencing both adjacent variant strings.
3. Four 114-byte error helpers load distinct Time tables at offset 32.
   Scan direct E8 candidates and decode each candidate from its containing
   FDE to check instruction boundaries. Three helpers have 37 distinct
   calling FDEs apiece, including the helper referring to the method by
   the side parser. Assign this repeated group to the second literal.
   The fourth has one caller at `0x4847fc0` and a table directly before
   the third shared table. Assign the isolated copy to the first literal.
   This placement inference is tested against all five methods. It leaves
   the original module names and indirect caller set unresolved.

| Time method | 114-byte helper | Literal |
| --- | --- | --- |
| `0x1560990` | none in this group | `0x467678` |
| `0x26a1800` | `0x269f010` | `0x7bd294` |
| `0x3d52940` | `0x3d4f340` | `0x7bd294` |
| `0x4e39670` | `0x4e4c610` | `0x467678` |
| `0x4e397b0` | `0x4e36a50` | `0x7bd294` |

## Comparison and limits

[unlinked.bin](unlinked.bin) agrees with all prior compiler windows and
1,682 of 2,000 native bytes. The sole mask in the earlier comparison
covered bytes 14 through 17. Apply the object's R_X86_64_PC32 with
`S - 4 - (method + 14)`. [linked.bin](linked.bin) matches all 2,000 bytes
without masks. [comparison.json](comparison.json) retains the per-method
offsets, hashes, earlier differences, table addresses, direct caller sites
and CIE/FDE bytes. CIEs and CFI programs match, with no LSDA. Replay permits
compiler hash suffix changes and source FDE CIE back-pointer movement after
independent verification. Neither changes the method bytes.

Each wrong placement passes the old mask and fails raw equality. 35 bind a
different copy of the same literal and 45 shift a singleton by one byte.
The [initial library experiment](initial-trial.txt) emitted 21-byte methods
with a separate GOT call to Formatter::write_str. The final build uses
ThinLTO and actual Serde trait objects. The 80 registry entries retain their
prior candidates. This does not establish caller identity, the writer
implementation behind dynamic dispatch, whole-table ownership, component
coverage or full ELF identity. No gate changes.

## Offline replay

Rust 1.95.0 on x86-64 Linux, Python 3.14.10 and Capstone 5.0.7. MIT probe,
[locked](Cargo.lock) serde_core 1.0.229 under
[MIT or Apache-2.0](../RE-002-node115-serde-core-visitor-defaults-census/licenses.json).
This yanked version remains pinned by the earlier Serde harness lock.
Cargo pruned that lock offline. This is a probe dependency, with no
assertion about the complete node build graph. Only the independent Rust
test executable runs. [Offline output](replay.txt) includes tool versions
and checksums.

```sh
P=research/work-items/RE-001-node115-visitor-diagnostics
cargo +1.95.0 test --locked --offline --manifest-path "$P/Cargo.toml" --target-dir work/visitor-id/replay
python3 -B "$P/rebuild.py" work/visitor-id/replay
python3 -B -m pytest -q tests/test_first_party_byte_census_115.py
```
