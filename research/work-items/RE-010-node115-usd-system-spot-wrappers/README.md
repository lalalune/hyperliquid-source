# RE-010 · UsdSend and SystemSpotSend admission

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

Each signed dword at 0x609f00 + 4 × index selects a central arm which
advances the tag pointer by eight bytes. Ranges below end exclusively.

| Index | Tag | Entry | Call | Wrapper FDE | Final callee |
|---|---|---|---|---|---|
| 40 | 0xae | 0x2bdabd4 | 0x2bdabe4 | 0x2c17dc0..0x2c182a9 | 0x2457b20 |
| 57 | 0xbf | 0x2bdaf66 | 0x2bdaf76 | 0x2c10d70..0x2c1128c | 0x283ca00 |

After resolving the user and testing both prior keys, arm 40 constructs
the iterator at 0x2c1802b. Its six words in memory are 1, 0, 1, 0, 4, 0.
Arm 57 first checks the payload's leading word against exchange +0xb8.
An index at or above the count returns error 0xfa under tag 15. From
0x2c11016 the accepted path writes 0, unused, 0, unused, 4, token.
The two absent payloads have no prescribed values.

Both call 0x451e890 (ordered set collection) and pass the result with
the effective user through 0x2c202b0 and 0x2c206b0. The second check
has flag zero. Both wrappers then pass a copy of the original caller
and the payload pointer to the final handler and forward its reply.
The [transfer packet](../RE-010-node115-transfer-handlers/README.md)
separately checks the collector, token-first iteration and downstream
handlers. The names and unobserved payload fields are model choices.

## Rebuild

The verifier applies [the two roots](handlers.patch) and [one error
tag](boundary.patch) to the [validator harness](../RE-010-node115-validator-dispatch/README.md).
It checks that the collector body agrees with
[transfers.rs](../../../src/action-dispatch/src/transfers.rs) after
substituting the harness type names. Keeping the general collector
function pointer live also allows variable optional inputs. In a
specialized probe with only the two constant pairs, the compiler
cleared all four endpoint words with vector stores in arm 57.

Two separate rustc 1.95.0 builds emit 16 units as LLVM bitcode. LLD
22.1.2 from the same toolchain performs a relocatable ThinLTO link.
The comparison reads the saved machine objects before final layout.
The control build uses rustc's ordinary pipeline. It computes the
destination pointer after the iterator stores. Moving the copy
optimization before the O3 ThinLTO pre-link pipeline yields the observed
order, with the address calculation first. These are reproducible build
choices. The original compiler settings remain unknown.

| Arm | Raw bytes equal | Equal outside fields | Control differences outside fields |
|---|---:|---:|---:|
| 40 | 1,201 / 1,257 | 1,197 / 1,197 | 56 |
| 57 | 1,252 / 1,308 | 1,248 / 1,248 | 41 |

All control differences are confined to the address calculation and
the stores. The verifier checks their entire order and compares every
other byte outside relocations. It validates one PC32, ten PLT32 and
four GOTPCRELX operands per body, each four bytes, including symbols,
addends, destinations, instruction boundaries and four dynamic bindings.
There is no instruction relaxation or additional masking. Mutating
each byte must break the comparison or change a resolved destination.
This adds two relocation-qualified wrappers and zero raw-equal bodies.
Callee implementations, referenced data, unwinding metadata and final
ELF layout remain outside these ranges.

## Evidence

Change types: non-ui

Test results: Linux x86-64 worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. Eleven transfer and selector tests passed per profile plus seven Python closure and call-site tests. [Validation log](validation.log) retains commands and test results.

Proof of change: [Comparison records](records.json) preserve both builds' difference offsets, linked targets and compiler versions. [Rebuilt](rebuilt.hex) and [control](negative.hex) bytes concatenate arms 40 and 57 in that order.

Runtime logs: [Offline comparison](comparison.log) covers 2,565 mutation checks. No captured executable ran.

## Replay

Use Python 3.14, Capstone 5.0.7 and rustc 1.95.0.

```sh
e=research/work-items/RE-010-node115-usd-system-spot-wrappers
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test transfers --test key_selector
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test transfers --test key_selector
python3 -B -m unittest -v tests.test_action_dispatch_closure_115 tests.test_action_dispatch_callsite_graph_115
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
