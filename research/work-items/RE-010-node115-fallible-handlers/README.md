# RE-010 · Fallible selectors and admission results

Component `action-dispatch`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection only. Addresses are linked VAs. Entry indices are zero based.

## Recovered behavior

Each entry resolves an override or alias. For a non-reducing action it
tests both the original and effective user against prior keys. The first
check at 0x2c202b0 borrows the selection. The second at 0x2c206b0 takes
ownership and receives the reduction byte. Both use the effective user.
The final call receives the original user. A selection error bypasses
both checks and the final call.

| Index | Entry | Key selection | Reduction | Delegated call |
|---|---|---|---|---|
| 14 | 0x2c168e0 | 0x27848b0, 56-byte rows | all flags at row +54 | 0x2e41890 |
| 36 | 0x2c1f370 | 0x2785b80, asset +72 | byte +77 | 0x29414e0 |
| 37 | 0x2c13e70 | 0x2785b80, asset +8 | false | 0x25c0200 |
| 38 | 0x2c09400 | 0x2785b80, asset +24 | false | 0x285e890 |
| 39 | 0x2c11af0 | 0x2785b80, asset +4 | false | 0x25bfd90 |
| 52 | 0x2c12690 | 0x2bdb5b0, inner tag | 0x36c30f0 | 0x2bdbaa0 |
| 62 | 0x2c17820 | 0x245b670 | false | 0x2c6bbf0, qword +32 |
| 68 | 0x2c1c680 | 0x2947ff0 | false | 0x29467e0 |
| 75 | 0x2c04350 | 0x23992e0 | false | 0x2399250 |
| 89 | 0x2c0bfa0 | 0x2785b80, asset +80 | false | 0x285d440 |
| 91 | 0x2c0f810 | 0x2a1eb80 | false | 0x2c6bbf0, qword +0 |

Offsets above are relative to the payload at tag +8. The order predicate
accepts zero rows. The MultiSig wrapper loads the same inner pointer at
payload +24 for classification and selection. The dispatcher receives the
outer payload. The classifier call uses GOT slot 0x64e7a78. Its own body
remains a separate comparison.

At 0x2399258 the EVM guard reads exchange +0x42ad. Zero takes the
0x92 rejection at 0x239927e. Otherwise 0x239926d calls 0x2c33880.
The guard maps success word 0x1a2 to tag 14, and failure to tag 15 plus
the 112-byte error. In particular, an admission write can occur before
a disabled EVM rejection. In the two deposits the loads at 0x2c17b60
and 0x2c0fb50 select different words for the same operation. The
continuation in `src/action-dispatch/src/selection.rs` now receives that
word. The original action and entry arguments remain available.

## Comparison and limits

The comparison uses the existing MIT ad_val_ref harness dependencies,
the account-wrappers SipHash projection, the typed classifier and the
dispatch payload types. `main.rs` and `inner.rs` compile in a temporary
directory with the original locked crates, without node code or data as
build inputs. The 15 success tags, alignment and error layout are a
compatible Rust representation. Unknown payload fields are opaque.
The classifier in a separate rlib preserves the observed indirect call.
The generic selector and sink boundaries distinguish targets even when
their projected payload types coincide. A black box at a boundary does
not reconstruct the called operation.

The [earlier comparisons](../RE-010-node115-asset-and-vault-handlers/README.md)
for indices 37, 38, 39 and 89 retain the unequal instruction schedules.
Returning a Rust Result and propagating selector and admission failures
with `?` reproduces the 30-byte intermediate error copy and descending
80-byte stores. A final `?` on the deposit itself yielded 1,353 bytes
versus 1,433 in each target. Matching on that final result preserves
the dedicated error path. These are source hypotheses supported by
the emitted bodies.

[records.json](records.json) pins all 12 complete FDE and STT_FUNC
comparisons, raw difference offsets and call bindings. [rebuilt.hex](rebuilt.hex)
contains unlinked compiler output. Of 15,556 bytes, 14,928 agree raw and
14,888 of 14,888 agree outside 167 four-byte object relocation fields
with addend −4. No raw-equal bodies. Only PLT32, GOTPCREL and PC32
operands are masked. The verifier independently checks the corresponding
linked destinations, the classifier slot, both panic slots and the memcmp
symbol. There are eleven entries in the 105-FDE dispatch map plus one
guard outside it. Callee bodies, data contents, unwinding metadata and
whole-module identity remain separate questions.

## Evidence

Change types: non-ui

Test results: Linux x86-64, working tree based on
`043140db1f03cf49f10d462436a5f385ad28abb3`. Both locked dependency
builds reproduced all 12 comparisons. The four Python controls and 41
release tests passed. Clippy passed with seven existing dependency cfg
warnings from vendored secp256k1. Run these commands from the repository
root with the offline Cargo cache and rustc 1.95.0.

```sh
f=research/work-items/RE-010-node115-fallible-handlers
export PYTHONDONTWRITEBYTECODE=1
python3 "$f/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_fallible_handlers_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
(cd "$f" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [The Rust tests](../../../src/action-dispatch/tests/fallible_handlers.rs)
fail with the three recovered branches removed. They exercise a missing
deposit token, truncated and full-width amounts, ordinary and frozen
aliases, user-class initialization, and both EVM flag states. The Python
controls change each linked operand, a relocation addend, user and asset
classification inputs, and both deposit loads. These tests are local
checks of the reconstruction. Full repository testing is tracked separately.

Runtime logs: [validation.txt](validation.txt) records both offline
rebuilds using `--deps` and the corruption controls. [handler-tests.txt](handler-tests.txt)
shows the negative control and the clean release run. A repeated-byte
0x22 fixture initially bypassed user classification because that address
is special. The ordinary-user test now uses 0x23. The first rebuild after
the negative control reused its test artifact. Clearing the action-dispatch
package in the isolated comparison target and rebuilding resolved that.
No captured executable was run.
