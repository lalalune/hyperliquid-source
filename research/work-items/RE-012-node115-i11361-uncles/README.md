# RE-012 · #11361 · Empty uncles in populated block replies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `6362725fd1021d69abd3f9fa8c5ea31672c74212`.

A successful reply from the checked archive path emits `"uncles":[]` before
`"transactions"` for both `eth_getBlockByNumber` and `eth_getBlockByHash`,
with either transaction view. The empty length comes from archive admission.
The generic projection and array writer both support nonempty inputs.

## From the stored count to the reply

Addresses are linked ELF virtual addresses. Subtract 0x1000 for text file
offsets. Read-only data uses its virtual address as the file offset.

1. The sequence and map decode arms call 0x41d5d90 through slot 0x64e25a8
   at 0x19693ee and 0x1969b95. Inside it, 0x41d5da5 calls 0x176cc20
   through 0x64e22d8. The latter loads the wire vector at +0x338 and
   takes its length at +0x10 (wire +0x348). The qword passes via stack
   +0x28 and the upper lane of XMM2 to block +0x358 at 0x176cd87.
2. The checked block begins at rsp+0xd0. Its length is therefore at
   rsp+0x428. Instruction 0x41d5f1b compares the entire qword to zero.
   Branch 0x41d5f24 sends every nonzero value to 0x41d5f85, which sets
   code 0x165 and returns tag 1. Both arms at 0x41d5db7 converge at
   0x41d5dbd. Every normal path to the 0x378-byte copy at 0x41d606f
   passes the zero-count branch. Remaining header checks can still fail.
   Success returns the payload at +8 and tag 0 at 0x41d6075.
3. Both decoders inspect the result tag before taking the payload at +8.
   The 0x3e0-byte row travels through 0x26985d0 and 0x2698f40 to worker
   0x2b2be60. The descriptor at 0x6449510 binds this worker at +0 and
   the result reader 0x2b16f30 at +0x18. Poll 0x2e4b46d calls that slot.
   The ready result holds tag 1 at task +0x38 and its row at task +0x40.
   The splits at 0x2a191e0, 0x2a0bf50 and 0x2a0b330 retain the length
   within their +0x28, +0x38 and +0x70 tails.
4. Registration calls 0x2a06103 and 0x2a06139 bind the hash and number
   methods. Their callback chains lead to 0x2a23350 and 0x2a24880.
   A hash hit becomes a number at 0x2a236ca. Calls 0x2a2372a and
   0x2a24ac8 reach the same 0x2a0b330 materializer. The populated
   0x378-byte copy at 0x2a0b5c6 feeds 0x1720370 through 0x2a0b784.
5. The projection loads rsp+0x8d0 (0x578 + 0x358) at 0x17206d7 and
   saves it at rsp+0x70. The two transaction modes set tags 0 and 1
   before reloading this length at 0x1720f3c. Zero skips the per-header
   loop. A positive length with successful allocation enters 0x1720fc7,
   advancing 0x300 per input and 0x20 per output item. The original
   length reaches output +0x3a0 at 0x1721081.
6. Both replies use 0x22d0ca0 and 0x260aba0. Tag 2 at 0x260ad46 takes
   the null arm. The populated arm calls 0x299e250 at 0x260ad6d.
   The writer passes vector +0x390 and key `uncles` at 0x299e332 before
   testing the transaction tag at 0x299e340. The array writer at
   0x25383b0 reads vector +0x10, hence block +0x3a0. Zero jumps from
   0x25383e0 to the closing bracket at 0x2538444. A positive count
   reaches 0x25383e8 for the first item and 0x2538430 for later items.

## Application and limits

Apply this field to the two populated `format_block_json` results in
`src/evm-rpc/src/handlers.rs` and
`src/hl-node/src/http_server/evm_rpc_views.rs`. Neither `RpcBlock` nor
`StoredEvmBlock` carries an independent ommer list. See `to_rpc_block` in
`src/hl-node/src/evm_blocks.rs`. The archive check in
`src/node115-db/archive-block/checked.rs` separately rejects
`!body.ommers.is_empty()` even when the root matches. Local execution and
restored blocks use the assumption that they represent admitted #115 blocks.

Preserve the pending, missing, error and digest-only fallback branches in
the source handlers. Unchecked values, other producers, header fields
including `sha3Uncles`, size, full field order and full response equivalence
remain outside this claim. The trace assumes well-formed selector tags,
ordinary returns, ABI-preserved registers, standard memcpy behavior and the
selected task completing normally. It checks selected copy operands, sizes,
dispatch and control flow. It does not model all aliases or prove scheduler
behavior. No coverage, matched-window or completion gate changes follow.

## Offline replay

Run at repository root with Python 3.14.10 and Capstone 5.0.7, x86-64 Intel
syntax. The checker reads only the pinned ELF and the local producer record.

```sh
set -eu
d=research/work-items/RE-012-node115-i11361-uncles
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" | cmp - "$d/validation.log"
```

`producer.txt` retains the original pair B producer trace, including
32 FDE hashes, selected instructions, data and relocations. The checker
verifies the whole target digest, resolves actual CIE and FDE records,
decodes each selected body without gaps and reproduces this file byte for
byte. `validation.log` adds three FDE hashes, seven relocations, route
instructions and the results of the independent checks. Together these
cover 35 FDEs, 36 producer copy sites, 10 reply copy sites, 12 relative
slots and the imported memcpy binding.

The log includes the decoded guard outcomes for 0, 1, 2, 2^32 and
2^64−1 and generic array branches for 0, 1 and 2. These are static
predicate checks. All 21 in-memory instruction mutations were rejected,
including width truncation, changed branch polarity, a changed callback,
a shortened copy and a shifted count. The unmodified checks passed again.
The static replay runs no captured executable and sends no traffic.

Related evidence is in `RE-012-node115-i11361-pair-b`,
`RE-009-node115-archive-admission`, `RE-009-node115-archive-joins` and
`RE-011-evm-block-projection-115`.

## Offline source checks

The two formatter changes were tested on `73eb63e2fdfedda0ee6f19f0279163ceaad502af`.
[The Rust log](rust.log) records the isolated store, formatter and executor
checks and 35 RPC tests. The source probe linked the RPC crate and used
the actual selected methods with a synthetic height and a local store.
Absolute checkout prefixes were removed from the log. No integrated
node run is claimed.

[The reply comparison](replies.log) checks both transaction views.
The only change to eight populated replies was the empty array immediately
before the transactions key. Four nulls were unchanged. Both processes
reloaded the same 946-byte synthetic store. Eleven other missing header
keys remain open. The historical [negative comparison](../RE-012-node115-i11361-pair-b/)
replays from its original source revision. The updated storage-slot
manifest follows a fresh debug and release replay with all eight checks passing.

The first command below tests both RPC selectors. The second builds the
restored-block case inside the node library. It requires compatible OpenSSL
development files and the other node build dependencies.

```sh
cargo +1.95.0 test --offline --locked -j1 --manifest-path src/evm-rpc/Cargo.toml \
  --test handlers_and_routing --test integration --test block_number_siblings_115 \
  --test block_array_commas --test block_hash_missing_115 --test block_number_missing_115
cargo +1.95.0 test --offline --locked -j1 --manifest-path src/hl-node/Cargo.toml \
  --lib restored_block_has_empty_uncles_in_both_transaction_views
python3 -B research/work-items/RE-011-i3922-evm-rpc-rebuild-slot-text/replay.py
```
