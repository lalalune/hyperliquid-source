# RE-012 #11361 pair B | What does a populated eth_getBlockByNumber reply lose?

Component `evm-rpc`. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `898dd468d26a28d03d3d8bd0a01dc2da3c948a75`.
The shared checkout advanced to `c4db87ea0eec8e557ab3191dcd55b63777366089`.
The selected Rust sources, synchronization test, ELF readers and selected registry
records were unchanged. Local tracking ref `b2b3c16216364e1ee9e94faa747090795201b5b4`
also had no relevant handler changes. Offline only. No hosted PR check or submission.

**Both Rust formatters agree on all six populated cases and omit 12 keys
emitted by #115.** In particular the successful block response always includes
`uncles` on this path. With an empty vector the fragment is `"uncles":[]`.
The discrepancy survives reloading the source block store. This is a static
target finding and a source fixture comparison, with synchronization still open.

## Reproduce

From the repository root with the base commit available locally, Linux x86-64,
Python 3.14.10, Capstone 5.0.7, rustc and Cargo 1.95.0, run

```sh
set -eu
p=research/work-items/RE-012-node115-i11361-pair-b
w=work/i11361-pair-b
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
sh "$p/replay.sh" > "$w/replay.log"
cmp "$p/offline.log" "$w/replay.log"
cmp "$p/target.txt" "$w/target.txt"
cmp "$p/payloads.tsv" "$w/payloads.tsv"
```

Only the selected Rust source runs. `source.py` pins the inputs with read-only
Git queries and uses `cargo build --locked --offline --quiet -j1 --lib --manifest-path src/bincode-fork/Cargo.toml`
and `rustc --edition=2024 -Ccodegen-units=1` with the resulting rlib. The exact
arguments, extraction ranges and two process launches are in [source.py](source.py).
All build and fixture writes go under `work/i11361-pair-b/`. No target execution,
emulation, networking or chain data. The coordinator owns repository-wide checks.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) records the digest, tool versions,
input hashes, checkpoint and output hashes, four target controls and metrics.
15 selected FDEs decoded from their starts, 14 registry extent and body hashes
checked, 6/6 populated replies differed from the target key set, 2/2 pending
source replies were `null`. Exit zero requires reproducing the mismatch.

Proof of change: the [W2 test](../../../src/hl-node/tests/evm_rpc_synchronized_ops_w2.rs)
builds a Rust mirror at lines 161–176 and compares HTTP bodies at 432–437.
Request 14 at line 402 asks for `["0x19",true]` after follower restart. The
earlier [projection](../RE-011-evm-block-projection-115/README.md) binds
the view flag and transactions. This packet joins the projector's size tag
and uncle count to the response writers and tests the shared omission directly.

Runtime logs: [offline.log](offline.log), [raw source results](payloads.tsv)
and [FDEs, registry IDs, relocations, instructions and data](target.txt).
All coordinates are ELF VAs, ends exclusive. Subtract `0x1000` for .text file
offsets. .rodata offsets equal VAs. No normalization. The verifier checks the
CIE encoding and actual FDE range behind each selected unwind table entry.
It uses Capstone Intel syntax and selected xrefs, without inferring ownership
from the index. The projector is checked independently of the 14 registry rows.

### Observations

* The method at `0x602436` is registered at `0x2a06139`. Relative slots
  `0x64508c0`, `0x6450b80` and `0x6445688` lead to `0x2dd5580`,
  `0x2d058b0` and `0x2a24880`. The call at `0x2a24ac8` enters `0x2a0b330`.
  Its populated branch passes the block and flag through `0x64e2258` at
  `0x2a0b784` to `0x1720370`. The successful result copy is `0x3c0` bytes.
* The two transaction views write 1 or 0 at `0x1720c85` and `0x1720ead`
  and join at `0x1720ebc`. Relative to the copy source `rsp+0x200`,
  `0x1720f1c` writes zero at +0x300 and `0x1720f28` writes one at +0x328.
  Copies of 0x370 then 0x390 bytes preserve both. These tags skip
  `totalDifficulty` and include `size` at `0x299e2c4` and `0x299e2f0`.
* The count from copied input +0x358 (`rsp+0x8d0`) passes via `rsp+0x70`
  to RBX. Zero takes `0x1720faa` then `0x1721017`. The result vector at
  +0x390 gets pointer 1 and length 0 at `0x1721079` and `0x1721081`.
* The response chain is `0x2d05ec0 → 0x22d0ca0`, `0x22d0e31 → 0x260aba0`,
  `0x260ad6d → 0x299e250`. Tag 2 instead writes `null` at `0x260ad4c`.
  For a present block the writer starts with `hash` and calls `0x22db990`
  at `0x299e2ba`. Its first 15 field calls through `nonce` have only writer
  failure exits. `0x22dbbe2` starts the conditional fields with the base fee.
* `0x299e31c` passes +0x390 and six bytes at `0x601e4d` to `0x25ac080`.
  The key goes through `0x25bf160` with zero escape entries, followed by
  the colon and tail jump `0x25ac101 → 0x25383b0`. After `[` the length
  at vector +0x10 selects `0x2538444` for `]` when zero. Only afterward
  does `0x299e340` check the separate transaction tag against 2.

## Implementation and comparison

[fixture.rs](fixture.rs) uses the original number parser, selector, populated
and pending arms (`http_server.rs:1075–1079`), `engine.rs:1978–1980`,
`EvmBlockStore` insert/encode/decode, and both `format_block_json` bodies
(`http_server/evm_rpc_views.rs:941–976` and `evm-rpc/src/handlers.rs:1203–1240`).
Small wrappers supply head 25 and the mirror transaction map. The fixture uses
W2's height, timestamp, gas limit, base fee and transaction inputs, synthetic
hashes, gas usage and receipt, plus a separate empty height-zero boundary.
Height 22 is absent at lookup only. One process writes the 303-byte store,
a fresh process decodes it. Truncation and trailing bytes both fail.
Explicit 25, latest and zero each exercise both transaction views. The
six populated outputs match their Rust mirror and remain identical on reload.

The static comparison follows successful writer returns, transaction tag 0
or 1, no withdrawals and no other optional header fields. It derives key names
from RIP-relative addresses and lengths. With base fee present it finds 20
keys, of which the source emits eight. The missing keys are `sha3Uncles`,
`miner`, `stateRoot`, `transactionsRoot`, `receiptsRoot`, `logsBloom`,
`difficulty`, `extraData`, `mixHash`, `nonce`, `size` and `uncles`.
With the fee absent the same twelve are missing and the source emits an
extra `baseFeePerGas`. Common keys also differ in order. This omission is
independent of the particular stored hashes and transaction values because
the formatter uses a fixed outer object.

Controls after authentication rename the key, read the vector pointer as
length, invert the zero branch and clear the size tag. Each changes the
comparison. Adding `uncles:null` fills only the name. Adding `uncles:[]`
matches the tested fragment while leaving eleven missing keys.

## Results and limitations

No live synchronized header, full engine restart, HTTP envelope, missing-height
fallback, exact size value, transaction contents or other field values are
validated against a running node. No full build, compiled byte comparison,
new registered windows, transitive helper closure or gate credit. Next trace
which archive header fields the synchronized store must retain to supply the
missing roots and bloom without inventing defaults.


## Historical baseline replay

The original missing-key comparison uses source slices from the base revision
above. Its verifier checks each historical file against the original offline
log and still checks the live build dependency lock. Later ledger and block
formatter changes do not replace the six archived negative cases. The
[empty-array comparison](../RE-012-node115-i11361-uncles/README.md) tests
the subsequent change to the executed-block reply.
