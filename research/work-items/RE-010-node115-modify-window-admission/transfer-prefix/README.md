# RE-010 #3919 Exchange transfer attempts before endpoint equality

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and working base f60474bae04063c8267978ed1e48b585cb96beff.
MIT. Unrebased ELF VAs throughout. Tested admission.rs SHA-256
83f974a67203fe8837e128111d807aba3fe367de15258744e35d0330ccd5e8a0.

## Reproduce

Run from repository root on Linux x86-64 with Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and GNU binutils 2.42. Only local Rust executes.

    p=research/work-items/RE-010-node115-modify-window-admission/transfer-prefix
    cargo test --locked --offline --manifest-path src/node115-modify-window-admission/Cargo.toml
    bash "$p/run.sh" >work/transfer3919.log
    cmp "$p/offline.log" work/transfer3919.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: paired-callers leaves different-length transfer destinations
unmatched. The placement-accounts study describes attempts at 0x2a83ef0.
This independently checks the two other destinations including raw tags,
padding and the order of both charges. The modify crate previously selected
the class-two route and reload condition only. Its new admission::begin_transfer
implements the common prefix and equal-endpoint exit.

Runtime logs: offline.log records the FDE hashes, six direct callers' sites
and immediate status tests in two wrappers, target bytes and projected outputs.
The observed slices are [0x55806e0,0x558076f) and [0x5580a23,0x5580a43),
plus [0x5580d10,0x5580d9f) and [0x558136b,0x558138c). Each increments
the state word at +0x1620 or +0xab0 with saturation before passing the
+0x1520 or +0x9b0 table to 0x4ef46d0. Both then call 0x582c0a0 and
increment the returned row's +0x38 with saturation. These are adjacent
to the earlier admission counts. The endpoint interpretation is inferred
from the placement callers. R8 and R9 compare with entry RSP+8 and +16.
Equal first words skip the second comparison when zero. The early return
writes zero at output +8 then u16 0x1a2 at +0, preserving bytes 2 through 7.
The continuation has written neither output field.

Test results: eight crate tests passed. The release probe agrees with
static instruction dataflow for 2,025 cases per layout, 189 early exits
each. Cases cross 0, MAX-1 and MAX counters with zero, noncanonical,
high-bit and differing payload inputs. Flipping JNE to JE in each decoded
prefix breaks the comparison. Two replays produced identical output.

## Limits

Lookup is abstracted as normal return of a distinct writable row. The
fixture uses initialized output bytes to expose the write set. It makes
no claim that native padding is initialized or available to consumers.
Raw tags outside the observed caller domain test only the branch predicate.
No full transfer implementation, compiled window, normalization, registration
or gate claim. Next compare the override lookup after unequal endpoints,
including the sentinel and the empty-tree branch.
