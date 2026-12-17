# RE-010 · Key selector body at 0x2bdb5b0

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This comparison covers the 865-byte core action-dispatch selector.
The exact FDE ends at 0x2bdb911 exclusive.

## Observations

The relative table at 0x60a080 has 92 slots. For each slot the
reconstructed destination relative to the function start agrees with
the corresponding native destination relative to the table after
resolving both to virtual addresses. There are 56 empty selections,
26 payload forwards, seven single-asset selections, one order path,
one UsdSend collector and one MultiSig re-entry. The verifier compares
the instruction path from each landing to the transfer or return.
The 29 call sites lead to 28 distinct FDE starts.

In UsdSend the instruction at 0x2bdb694 computes reply +8 before
the iterator stores. The six qwords in memory are 1, 0, 1, 0, 4, 0.
The Rust input supplies two present zero DEX indices and token zero.
The call at 0x2bdb6d6 passes this iterator to 0x451e890. Success uses
word 0x1a2. The [previous build](../RE-010-node115-key-selector/README.md)
computed the destination after the stores. Replaying it gives the same
691/865 raw and 689/745 outside relocation fields, with all 56
residual offsets in the 57 bytes beginning at +0xe4.

## Comparison

The verifier hashes the previous packet inputs, reproduces the previous
object body and checks every route and difference offset. It compiles
the same Rust sources twice with `-Cno-prepopulate-passes` and
`-Cpasses=function(memcpyopt),default<O3>` added. Running the copy
optimization before the standard O3 pipeline reproduces the target
instruction order. The original compiler configuration is unknown.
No source, IR, instruction or table bytes are patched.

The two fresh builds agree. Of 865 bytes, 747 agree directly.
All 745 bytes outside one PC32 and 29 PLT32 four-byte fields agree.
The verifier checks operand locations, kinds, addends, selector
methods, destinations and instruction boundaries. The 368 bytes
of table entries are checked separately and earn no body credit.
The result adds one relocation-qualified function and zero raw
matches. Callee bodies, referenced data outside this table, unwind
metadata and final ELF layout remain separate questions.

## Evidence

Change types: non-ui

Test results: Linux x86-64 worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. Both selector tests passed in each profile. The five Python tests covering the earlier negative comparison, its controls and the scope audit passed. [Validation log](validation.log) retains commands and summaries.

Proof of change: [Comparison records](records.json) preserve source hashes, compiler details, tables, destinations, operand masks and baseline offsets. [Raw section](rebuilt.hex) contains unlinked rustc bytes.

Runtime logs: [Offline comparison](comparison.log) records both builds, the baseline and 1,233 individual mutations. A mutated instruction byte must fail the comparison or the destination check. A mutated table byte must fail the resolved table comparison. No captured process was started.

## Replay

Use Python 3.14, Capstone 5.0.7 and rustc 1.95.0 via rustup.

```sh
e=research/work-items/RE-010-node115-key-selector-body
python3 -B "$e/verify.py"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test key_selector
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test key_selector
python3 -B -m unittest -v tests.test_action_dispatch_key_selector_115 tests.test_action_dispatch_closure_115
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
