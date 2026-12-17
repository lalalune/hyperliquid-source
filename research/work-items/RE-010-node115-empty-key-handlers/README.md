# RE-010 · Empty admission sets and the agent abstraction calls

This evidence covers Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked virtual addresses. The six central handlers
are distinct entries of the table at `0x609f00`. The two inner handlers
are additional callees outside the 105 functions of the dispatch map.

## Observed calls

| Index | Central entry | Inner entry or shared destination | Final call | Arguments after admission |
|---:|---|---|---|---|
| 5 | 0x2c03ed0 | 0x2bfb830 | 0x2bfb830 | Exchange, original user |
| 17 | 0x2c0f350 | 0x2c77640 | 0x2c77640 | Exchange, original user, payload |
| 28 | 0x2c12c10 | 0x2ceb570 | 0x2ceb570 | Low byte, original user, exchange |
| 64 | 0x2c116b0 | 0x2bed270 | 0x2bed270 | Exchange, address of three words |
| 72 | 0x2c1e920 | 0x2668e80 | 0x2c767d0 | Exchange, copied user, user address, 2, 0 |
| 78 | 0x2c15660 | 0x2399970 | 0x2c767d0 | Exchange, copied user, user address, low byte, 0 |

Each central entry resolves an override or an alias, checks the prior-key
set against both addresses, and passes an empty set to both shared checks.
The checks receive the effective user and the second gets flag zero. After
both succeed, the original user reaches the per-action code. At 64 the
context byte at +0xb9a equal to 3 gives error 0x91. Otherwise the entry
passes the address 0x5ff7b8 to the fee call. Its three little-endian words
are 0xf6401a, 0 and 0. Both the Rust data section and linked data are checked.
The amount or meaning of those words is outside this comparison.

At 28 and 78 the central switch loads a dword, then the wrapper zero-extends
`bpl`. The inner set handler loads one byte from its payload pointer before
copying the 20-byte user. Moving this load after the copy changed 17 bytes
at equal extent. Both agent modes call 0x2c767d0 from their respective
central and inner paths. At 28 the callee supplies the full reply. At 5,
17, 72 and 78 the wrapper converts a successful 0x1a2 return into 0x0e
and carries the 112-byte error to the 0x0f reply on failure.

## Measurement and limits

Eight disjoint .eh_frame FDEs match eight complete unlinked Rust STT_FUNC
sections after accounting for actual ELF PC32, PLT32 and GOTPCREL fields.
Zero functions are raw-equal. Of 7,253 bytes, 6,931 are raw-equal, and all
6,905 non-relocation bytes agree. The 87 four-byte operands have addend -4
and individually checked instruction destinations, data addresses or slots.
`records.json` preserves their order, raw differences, target and object
hashes, section extents and source inputs. `rebuilt.hex` contains only
unlinked output of the Rust build. No instruction is patched or padded.

`handlers.rs` builds on the earlier MIT ad_res_unit harness. The verifier
uses its locked allocator, alias and admission declarations, set, hasher,
error and reply layouts. It names the mode byte in an existing gap and
adds the observed mode error. The final calls and shared dependencies are
opaque for this comparison. The inner user parameter follows the copied
argument in the inner switch. Equivalent register passing alone cannot
establish the original Rust source type. The proof excludes callee bodies,
unwind metadata beyond the boundaries and whole-module identity.

## Offline replay

The default reads stored Rust sections. The rebuild uses rustc 1.95.0,
16 codegen units, ThinLTO, optimization level 3 and overflow checks with
the locked workspace under RE-010-node115-action-dispatch-logic-byte-matches.
Use `--deps path/to/release/deps` with an existing dedicated build of that
workspace. The allocator, equality crate and indexmap retain their existing
licenses. Only `--write` regenerates stored records.

```sh
python3 research/work-items/RE-010-node115-empty-key-handlers/verify.py
python3 research/work-items/RE-010-node115-empty-key-handlers/verify.py --rebuild
python3 -m unittest -v tests.test_action_dispatch_empty_key_115
(cd research/work-items/RE-010-node115-empty-key-handlers && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Two offline rebuilds from separate release dependency
directories and three verification tests passed. See `validation.txt`
for the working tree base, tool versions and raw results.

Proof of change: The verifier checks the eight roots and ties final
calls to the direct switch or the inner handler reached from it.
Negative controls change each of 87 operands, object symbol names,
extents, mode values, load widths and a fee data word.

Runtime logs: `validation.txt` contains the actual offline analysis logs.
No captured executable was run.
