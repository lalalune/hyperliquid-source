# RE-010 · BatchModify, Cancel and CancelByCloid

Component `action-dispatch`. Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection only. All addresses are linked VAs.

## From the central switch to each item

| Index | Wrapper | Collector | Delegated body | Raw | Equal outside object relocations |
|---|---|---|---|---|---|
| 2 | 0x2c12050 | 0x2784740 | 0x2cf02c0 | 1459/1595 | 1454/1531 |
| 3 | 0x2c0ede0 | 0x27852b0 | 0x2c2c470 | 1326/1387 | 1323/1323 |
| 4 | 0x2c1fd40 | 0x2785a10 | 0x2c2f7d0 | 1322/1380 | 1316/1316 |

Each wrapper checks at most 10,000 rows before collection. The two
cancellation entries always reduce. They skip the prior-key comparisons,
admit the effective user, copy the original user and clone the vector.
The byte at payload +24 follows the clone even when empty. The allocation
and copy lengths scale by 16 or 20. The empty pointers and allocation
failure paths show alignments 8 and 4 respectively. Both entries map a
0x1a2 word and the following vector to success tag 1. Failure maps to
tag 15 and retains the 112-byte error.

The entry for index 2 walks the flag at +78 with stride 80. On length
failure it passes 0x158 to 0x42320d0, whose branch at 0x423211a leads
to the epilogue for this tag. The selector still returns 0x158. A valid
batch delegates to 0x2cf02c0. This clones the rows and reads payload +24.
The calls at 0x2cf03da and 0x231cbb1 lead to the loop at 0x2702b60.
At 0x2702c23 the original user, separate 24-byte key and 56-byte
order, and the shared byte reach 0x2c26ca0. The loop advances 80 input
bytes and 112 result bytes per iteration.

The two cancellation paths extend the [earlier routing evidence](../RE-010-cancel-routing-115/README.md).
Both checks use a 10,001 threshold. The two collectors create the same
32-byte request shape.

* At 0x231c620 the first qword becomes an ID at output +16. The asset
  at +8 goes to output +0 and the key tag at output +8 is zero.
* At 0x231af70 all 16 client bytes go to output +9. The final dword
  becomes the asset and the key tag is 1.

The counter at exchange +0xb50 receives a saturating addition of the
converted length before the item loop. Two indirect predicates on the
original sender then decide whether to copy the 12-byte clock at +0x60
to +0x4288. The slots resolve to 0x421a520 and 0x421a3c0. The verifier
reads all 32 SIMD operands, checks zero padding and reconstructs the
16 addresses. The source groups are sorted separately. The node compares
each group in a different order, recorded in `verify_sets`. Three more
addresses admitted by the nonce-window wrapper are absent here. The clock
copy can occur with zero requests. Kinds 2 and 3 are separate from the
input byte. The calls at 0x2c2c59b and 0x2c2f907 both reach 0x231d1c0,
which calls 0x2704e50. The loop at 0x2704f87 calls 0x2c6ad70 for each
request and preserves one 112-byte result per input.

## Reconstruction and limits

[selection.rs](../../../src/action-dispatch/src/selection.rs) now supplies
owned, converted rows to the continuation and updates both projected
account fields. [batches.rs](../../../src/action-dispatch/src/batches.rs)
models the observed fields. Inferred names include ID, client key and
mode. The safe path converts directly from validated detached bytes.
It skips an intermediate allocation and does not expose native padding.
`HandlerArgs` is now Clone and owns its vectors. The original view is
available on the call. Missing time for a tracked sender is a projection
error before either batch field is updated. The native exchange has a
clock. Per-item matching, result contents, unwind effects and downstream
exchange behavior remain separate work.

The comparison build adapts the MIT fallible-handler harness, using the
same locked dependencies. The entry wrappers use a projected Rust ABI.
Collectors, checks, calls and cleanup outside the compared functions are
opaque. Keeping the cloned request live as a local before the fallible
call reproduced both cancellation extents. Directly matching the final
result was 54 bytes short in each case. Initially identical collector
stubs merged, which failed the symbol binding check. The harness now
distinguishes their actual row sizes.

[records.json](records.json) retains all three FDE and STT_FUNC extents,
difference offsets, inputs, call bindings and selected downstream sites.
[rebuilt.hex](rebuilt.hex) contains unlinked Rust output. The two
cancellation comparisons qualify across 2,767 bytes, 2,648 raw-equal,
2,639/2,639 equal outside 32 relocation fields. No body is raw-equal.
Only four-byte PC32, PLT32 and GOTPCREL fields with addend −4 are masked.
All 48 operands across the three comparisons are checked independently.

Index 2 remains unequal. At offset +0x227 the target branches on equality
to +0x4be and otherwise jumps to +0x237. The rebuild branches on
inequality to +0x236 and otherwise jumps to +0x4be. Matching instruction
indices establish the same two successors across the one-byte shift.
The verifier checks all 332 instructions with local destinations expressed
as instruction indices, external operands checked separately, and no-op
lengths ignored for this secondary check only. The 77 differing bytes
outside relocation fields remain counted as differences. The registry
receives only indices 3 and 4. No full component identity claim.

## Evidence

Change types: non-ui

Test results: Linux x86-64, base `043140db1f03cf49f10d462436a5f385ad28abb3`.
Two offline dependency builds reproduced the comparisons. Five Python
controls and 50 release tests passed. Clippy passed with seven pre-existing
cfg warnings in vendored secp256k1. From the repository root with offline
crates and rustc 1.95.0 available, run the following.

```sh
b=research/work-items/RE-010-node115-batch-handlers
export PYTHONDONTWRITEBYTECODE=1
python3 "$b/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_batch_handlers_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
(cd "$b" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [Rust controls](../../../src/action-dispatch/tests/batches.rs)
cover aliases in both directions, all 19 nonce entries and one-byte
changes, saturation, row order and duplication, all ID widths, 10,000
and 10,001 rows, missing mode, missing time and malformed lengths. The
Python controls mutate linked operands, a collector binding, branch
polarity, flags, conversion offsets, stores and caller groups.

Runtime logs: [validation.txt](validation.txt) contains offline rebuilds
with `--deps`, controls and the Rust release and Clippy summaries.
Repository-wide tests are separate. No captured executable was run.
