# RE-011 #3922 · Block logsBloom in both transaction views

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `evm-rpc`. The change adds the missing `logsBloom` to
`src/evm-rpc/src/handlers.rs` and checks both transaction views in
`src/evm-rpc/tests/handlers_and_routing.rs` and
`src/hl-node/tests/evm_blocks_and_rpc.rs`.

The early comparison at `fd7a1462031a914540399eb9d74243eb02b142af`
showed that the two responses could agree while both omitted the
bloom. By `e10d0b93297546a78de53f4675311a8e9db5cca0`, the node used
`StoredEvmBlock::json` and already serialized the field. The remaining
omission was in the in-memory handler. The node test checks the same
value after restoring a checkpoint.

## Target observations

The [block projection trace](../RE-011-evm-block-projection-115/) follows
the by-number and by-hash callbacks to their common response. The
offline [replay](verify.py) checks the following calls and tail jump
in the pinned image and interprets the complete populated-block writer.

| ELF VA | Observation |
| --- | --- |
| `0x260ad6d` | Response calls block writer `0x299e250..0x299e40b`. |
| `0x299e2ba` | After hash, the header writer `0x22db990..0x22dbd58` receives the same block pointer. |
| `0x22dba6f..0x22dba85` | Header +0x100, key bytes `logsBloom` at `0x5eaa82` and length 9 reach `0x262d8a0`. |
| `0x262d924` | The entry writer tail-jumps to fixed-byte encoder `0x298c310..0x298c3fd`. |
| `0x298c3d9` | Quoted-string writer `0x25bf160` receives 514 bytes, a 0x prefix and 512 lowercase digits. |

The [raw block replies](target.log) cover transaction tags 0 and 1
with empty transaction arrays. Each tag was tested with zero bits,
the interpreted receipt bloom of one log, that of two logs and bytes
0 through 255 in order. The replay uses the existing
[receipt interpreter](../RE-011-i3922-receipt-logs/) for the accrual
at `0x144f630`. Its receipt bits supply the synthetic header input.
Changing the field offset, key length or encoded length in the
interpreter overlay alters all eight cases for each control.

## Implementation and limits

The target reads its header directly. The local executed-block model
uses the union of the committed logs' address and topic bits. Its
checkpoint retains the log fields. The new projection accrues these
bits without copying log data. The
library uses the archived header keyed by block hash, including an
all-zero value. Only fixtures without that field select receipts by the
block's transaction hashes. The node
uses the receipts stored in the block. The represented header fields
follow the relative order in the interpreted reply.

The fallback needs internally consistent local blocks. It cannot recover
the original bloom when the header is absent and receipts are missing. The other native header fields absent from
the local model, the live producer and physical record format remain
open. The interpreter uses a synthetic writer, allocation and memory
hooks, the existing receipt sender hook and the scalar hex path.
No captured binary execution, code-window comparison or gate change.

## Earlier comparison runs

- These non-UI runs cover the earlier revisions and their then-current patches.
- Proof of change: the new library assertions exercise both methods and
  both transaction views, checking empty, one-receipt and two-receipt
  blocks against observed bit positions. The node test executes LOG0
  through LOG4 plus a revert, checks the block bloom, then reopens its
  checkpoint and reads back the same reply.
- Runtime logs: [target.log](target.log) and [offline.log](offline.log)
  contain the interpreter output, both original assertion failures,
  candidate file hashes and Cargo test results. Dependency warnings and
  trailing whitespace are omitted from Cargo output.
- Test results: 137 RPC tests, 20 node integration tests and 25 HTTP
  library tests passed. The focused release case passed. Selecting only
  the first receipt, selecting all blocks, reversing byte order and
  hashing only addresses each failed the new case. Restoring the
  candidate made the case pass again. A second run on source base
  `cc7652c8d1880e66fe2262ded09e27b99f261b15` with both patches
  passed 138 RPC tests, 20 node integration tests and 25 HTTP tests.

## Replay

From the repository root with the pinned image and Rust 1.95.0.

```bash
set -eo pipefail
d=research/work-items/RE-011-i3922-block-logs-bloom
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" | cmp "$d/target.log" -
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_TARGET_DIR="$PWD/work/nodereads-target"
cargo +1.95.0 test --locked --offline --manifest-path src/evm-rpc/Cargo.toml -- --test-threads=1
cargo +1.95.0 test --release --locked --offline --manifest-path src/evm-rpc/Cargo.toml \
  --test handlers_and_routing block_bloom_covers -- --test-threads=1
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --test e2e_node_runtime --test offline_server_and_state_api \
  --test evm_blocks_and_rpc --test evm_rpc_earliest_tag \
  --test evm_rpc_synchronized_ops_w2 -- --test-threads=1 2>&1 | cat
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib http_server:: -- --test-threads=1
```
