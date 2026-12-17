# RE-010 · Both inner dispatch routers · #3924

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static linked VAs. Tested from c315f41a413a05380c2fb11a90811b777a07636e.
The [original switch packet](../RE-010-node115-dispatch-switches/README.md)
was short by 120 bytes in each function. The [aligned build](../RE-010-node115-dispatch-switches-aligned/README.md)
recovered both lengths but retained five different branch bytes per function.

## Reconstructed guard

[modify.rs](modify.rs) separates the arm 63 mode check into an always-inlined
function. The caller copies the user first. Mode 3 returns the mode error
without mutation. Otherwise the implementation passes the copied user and
payload to the existing mutation boundary and maps unit success to tag 14.
The verifier builds the previous Rust harness with only this expression
replaced and the new function appended. Helper boundaries in the original
source remain unknown.

The change in compiler output is in **arm 75**. At direct +0x333 and timed
+0x31f the conditional now takes the error branch to +0xe4e and +0xe52.
The following jump takes success to +0x1087 and +0x108b. All ten changed
bytes are ordinary code and compared literally. Restoring the previous
inline expression reproduces all ten differences.

| Complete FDE | Bytes | Raw equal | Equal outside fields | ELF fields |
|---|---:|---:|---:|---:|
| 0x2bdbaa0..0x2bdcb65 | 4293 | 3921 | 3901/3901 | 98 |
| 0x55f99b0..0x55faa79 | 4297 | 3947 | 3905/3905 | 98 |

Each fresh baseline reruns the aligned verifier's caller, table, argument
and operand checks. Both new builds must agree on each full function,
its symbol, all 92 landing offsets and every relocation. Compiler FDE
ranges, ELF symbol sizes and linked FDE ranges must agree. PC32, PLT32
and GOTPCREL fields are four bytes wide with addend -4. The verifier
resolves each against its checked destination and compares the entire
placed result. The recursive calls at +0xda4 and +0xda8 have no mask.
[records.json](records.json) includes raw differences, hashes, destinations
and the derived source digest. [rebuilt.hex](rebuilt.hex) contains only
unplaced rustc output. No new credit for the central switch. Callee
implementations, unwind program equivalence, other data and whole-component
identity remain open.

## Evidence

Change types: non-ui

[Offline log](offline.log) covers two rustc 1.95.0 builds and five Rust
tests on synthetic inputs. Fifteen targeted Python tests and 263 dispatch
crate tests passed. Corruption controls cover the ten changed bytes, local
recursion, field contents, destination swaps, table order and extent.
No captured node was executed. Reproduce from the repository root with
Python 3 and Capstone 5.

~~~sh
q=research/work-items/RE-010-node115-router-mode-guard
python3 -B "$q/verify.py"
python3 -B -m unittest tests.test_action_dispatch_router_mode_guard_115 tests.test_action_dispatch_switches_aligned_115 tests.test_action_dispatch_switches_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~
