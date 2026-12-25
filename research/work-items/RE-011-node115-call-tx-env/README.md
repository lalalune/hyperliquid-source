# RE-011 #3922 · transaction environment of a simulated call 0x2a04660

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe code and checker are MIT. Dependencies keep their own licenses. `evmdb/` is the
declared account store of RE-011-i3922-cache-db-commit-basic, and `check.py` reuses that
packet's frame and reference comparison. No gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e, LLVM 22.1.2). Only
the locked fetch needs registry access. Use fresh paths.

```sh
set -e
p=research/work-items/RE-011-node115-call-tx-env
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
bash "$p/build.sh" work/ct_a
bash "$p/build.sh" work/ct_b
python3 -B "$p/check.py" work/ct_a work/ct_b >work/ct.log
cmp "$p/offline.log" work/ct.log
```

`--write` refreshes bodies.bin and records.json. `--register` upserts the window after an
overlap check. Nothing built here is run, and neither is the captured node.

## Result

[0x2a04660, 0x2a05ab8), 5,208 bytes, equals the target outside its 43 relocation fields, with
the same CIE, CFA program and 20 LSDA call-site rows. Two builds give the same bytes. It is
called from 0x2a07040 and 0x2a098b0.

The function takes the block environment, a `TransactionRequest` and the simulation's
`CacheDB`. It

1. fills in a missing nonce with the sender's nonce from `CacheDB::basic` (0x294e890). A
   missing sender counts as the zero address and a missing account as nonce 0;
2. runs the published `TryIntoTxEnv<TxEnv>` of alloy-evm 0.37.1 for the request, including
   `CallFees::ensure_fees` (0x143e910);
3. maps an error into the RPC error of `z_forks/reth-rpc-eth-types`.

## Observation

- The error map is the byte constant 0x1c0f0f0f0f0e and the table at 0x602e28. Conflicting
  fee fields give outer variant 14. The three fee cap errors and the missing blob hashes give
  outer variant 15 with inner variants 15, 12, 13 and 31. A bad input gives outer variant 28.
  These are the positions of the same messages in the Displays 0x5bd7df0 and 0x5bd8880
  (RE-008-node115-foundation-eth-api-error-display and -rpc-invalid-tx-error-display).
- 0x22b1f80 is `Vec::from_iter` for the authorization list: `SignedAuthorization` (0x88 bytes)
  mapped with `Either::Left` into 0x90-byte elements. Its window has a label with stand-in types.

## Inference

- `evm_rpc/src/reth_rpc_helpers_copied.rs` is named by another function of this crate. A copy
  of reth's `create_txn_env` would fit this body. The file of this function is not proved.
- Function, parameter and field names, and the payload types of `errors/src/lib.rs` that this
  function does not touch, are the probe's.

## What decided the bytes

- `alloy-*` 2.1.1 and 2.5.0 gave the same code. 2.1.1 is the version of the panic locations.
- With `.map_err(Into::into)` instead of `Ok(..?)` the body has 5,197 bytes. With the sender
  in its own `let` the frame is 32 bytes larger. With an `unwrap` of the infallible result the
  frame differs too.
- The other functions in src/lib.rs only keep helpers out of line. Without a second direct user
  of the sidecar's drop glue, LLVM inlines it into the `Option` glue (4,963 bytes). Without a
  second user of the authorization `from_iter` that call is inlined (5,499 bytes). They are a
  build device and not evidence of the node's source, and two codegen units are one that works.

## Limits

- 18 fields are proved equal, 24 are open (memcpy, bcmp, jemalloc and unwind resume have no body
  here), and one differs: this build's `CacheDB::basic` has other bytes than 0x294e890, which
  RE-011-i3922-cache-db-commit-basic matches in its own build.
- An unplaced object only. Final link placement and runtime behaviour are not tested.

Controls in check.py: a changed code byte, a changed constant, a shortened frame, a changed CFA
program, a changed opcode and an omitted relocation field are all rejected.
