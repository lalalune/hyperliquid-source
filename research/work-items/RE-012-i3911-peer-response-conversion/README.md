# RE-012-i3911-peer-response-conversion: what the #115 conversion 0x4fae2f0 accepts from a peer

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `66a9542745`
- Claim status: observation (replayed #115 bytes), and an implementation tested against it:
  `convert_peer_payloads` in `src/net-utils/src/tcp/peer_response.rs` (feature `peer-response`) reproduces 26/26 rows.
- Scope included: the conversion `0x4fae2f0..0x4faea70` (FDE, 1,920 B, 370 instructions), reached through slot
  `0x64ebb80`, with the pair collector, the vector growth, the output-element drop and the Keccak sponge it calls.
  Excluded: the payload hash `0x57e8d40` (scripted, see below), the payload field drops `0x4f34080`/`0x5b1fc50`,
  the input drops `0x5b50990`/`0x59ce170`, `Arc::drop_slow` `0x5a8e7c0`, the unwind paths, and the payload type
  itself (consensus code). No byte window and no progress gate.

## Question

The outcome packet [RE-012-i3911-rpc-exchange-outcomes](../RE-012-i3911-rpc-exchange-outcomes/README.md) scripted
the conversion that the RPC exchange `0x59f73d0` runs on a decoded response (`call *0x64ebb80` at `0x59f89ca`).
What does `0x4fae2f0` check, what does it return, and when does it return no vector (exchange tag `0x14`)?

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-peer-response-conversion/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features peer-response --lib peer_response
bash research/work-items/RE-012-i3911-peer-response-conversion/mutations.sh   # from the clone root
```

Python 3 standard library; `verify.py` runs `tools/x86_115.py` on the pinned bytes, offline, in about
4 s. The binary is never executed. Its output is in [offline.log](offline.log); `records.json` holds every case's
allocations, frees, drop calls, hash calls and output elements.

## Evidence

### Harness

Run as #115 code: `0x4fae2f0`; the collector `0x5acc6d0` and its `IntoIter<Arc<_>>` drop `0x59d1000`;
`RawVec::grow_one` `0x59635e0` (slot `0x64ebb88`) and `finish_grow` `0x5963650`; the output-element drop `0x5b4db60`
and its pair-vector drop `0x5b0dd90`; the Keccak absorb `0x5cda910` (slot `0x64e0148`), pad-and-squeeze `0x5cdad40`
(slot `0x64e0150`) and keccak-f `0x5cda380` (slot `0x64ecb70`). Slots are checked against `.rela.dyn` before the run.

Scripted, inputs recorded:
- `0x57e8d40`, the payload hash. It allocates the 29-byte label `Hyperliquid Consensus Payload` (`0x936313`, checked),
  times and serializes the payload (`0x5823db0`) and hashes it. The script returns the hash the case assigns to the
  payload's 0x178 bytes (a function of the bytes; every payload in a case is distinct). It receives `&{0u64, &payload}`.
- the drops listed under Scope, memcpy (`0x64df508`, GLOB_DAT `memcpy`) and the jemalloc entry points.

Arguments: `rdi` the output (`Option<Vec<_>>`, niche `0x8000000000000000` in the first word), `rsi` the input
`Vec` of 0x190-byte entries, `rdx` the 40-byte request: a 32-byte hash and a `u64` floor at `+0x20`.

### Layout read by the conversion (offsets into an input entry)

| Offset | Use | Where |
| --- | --- | --- |
| `+0x000` | first word `0x8000000000000000` ends the run | `0x4fae404..0x4fae40a` |
| `+0x000..+0x018` | `Vec<[u8; 32]>` of transaction hashes | `0x4fae4d7..0x4fae4e7`, `0x4fae672` |
| `+0x018` | `0x8000000000000001` selects round `+0x050` and link `+0x068` | `0x4fae4f8`, `0x4fae742` |
| `+0x0a8` | `0x8000000000000001` (with `+0x018` not) selects link `+0x060` | `0x4fae72c` |
| `+0x050` / `+0x0a0` | the round compared with the floor (otherwise `+0x0a0`) | `0x4fae500..0x4fae514` |
| `+0x060` / `+0x068` / `+0x0f0` | 32-byte link: the hash the next entry must have (otherwise `+0x0f0`) | `0x4fae734..0x4fae76b` |
| `+0x178..+0x190` | `Vec<Arc<_>>` of transactions; Arc `+0x18`/`+0x20` are the bytes' pointer and length | `0x4fae560..0x4fae569` |

The payload is the first 0x178 bytes. The output element (0x1b0 bytes, `0x4fae773..0x4fae7c4`) is the payload, then
the `Vec<([u8; 32], Arc<_>)>` built by `0x5acc6d0` (0x28-byte pairs) at `+0x178`, then the payload's hash at `+0x190`.
So the "last 32 bytes" the outcome packet scripted are the hash of the last payload.

### Observations (26 cases, `vectors.tsv`)

- **Length.** `lea -0x12d(%rax),%rcx; cmp $-0x12d,%rcx; ja` (`0x4fae315..0x4fae323`) accepts 1..=300 entries.
  0 and 301 entries return no vector without hashing anything; the input is dropped (`0x5b50990`) and freed.
  300 entries give 300 elements, capacity 512 (growth 4, 8, ..., 512 through `grow_one`).
- **Run end.** An entry whose first word is the niche ends the run with the elements so far: `[None, x]` gives an
  empty vector (exchange tag `0x2e`, length 0), not a rejection. The remaining entries go to the iterator drop.
- **Hash chain.** The first payload's hash must equal the request hash; each later payload's hash must equal the
  previous payload's link (all three link fields tested). A mismatch anywhere rejects the whole response.
- **Floor.** For every entry but the first, `round.saturating_add(1) > floor` (`inc`, `cmove -1`, `cmp`, `jbe` at
  `0x4fae517..0x4fae52d`). Round = floor passes, floor - 1 fails, and round = floor = `u64::MAX` fails (saturation).
  The first entry's round is not checked (`test r15,r15; je` at `0x4fae4ef`).
- **Transactions.** The transaction count must equal the hash count (`0x4fae53b`), and the Keccak-256 of each
  transaction's bytes must equal its hash, in order (rate `0x88`, pad byte 1 at `0x4fae5f8..0x4fae604`; the
  reference `keccak256` in `verify.py` gives the expected hashes, and an empty transaction hashes to `c5d246…a470`).
- **Rejection.** Every rejection writes the niche to the output (`0x4fae814`), releases the failing entry's
  transactions (Arc count -1, `drop_slow` when it reaches 0), frees its buffers and drops the elements already built
  (their pairs release their transactions too). Accepted transactions keep their reference in the output.
- Coverage: 292 of 370 instructions executed; the rest are unwind paths.

Callers (observation): slot `0x64ebb80` is called at `0x59f89ca` (the exchange `0x59f73d0`) and at `0x5a798bc` in
`0x5a79730`, a function whose locations include `node/src/consensus/rpc.rs` and `server.rs` (lane i3926 territory,
see [RE-008-i3926-rpc-request-5958ef0](../RE-008-i3926-rpc-request-5958ef0/README.md)). The exchange itself is
called once, at `0x58629db` in `0x5862980..0x5862cda`. Not analysed further here.

Byte-patch controls (`--self-test`), each changing the observations:

| Control | Site | Cases changed |
| --- | --- | ---: |
| upper bound 300 to 299 (`lea` displacement) | `0x4fae315` | 2 |
| lower bound 1 to 2 (`cmp` immediate) | `0x4fae31c` | 9 |
| no hash check (`jne` to nop) | `0x4fae4d1` | 3 |
| no floor check (`jbe` to nop) | `0x4fae52d` | 3 |
| floor checked on the first entry (`je` to nop) | `0x4fae4f2` | 14 |
| no transaction count check | `0x4fae53b` | 2 |
| no transaction hash check | `0x4fae694` | 3 |
| SHA3 padding (pad byte 6) | `0x4fae604` | 3 |
| variant link `+0x068` to `+0x060` | `0x4fae74a` | 2 |

## Implementation and comparison

`convert_peer_payloads` (`src/net-utils/src/tcp/peer_response.rs`, feature `peer-response`) takes the entries as
`Vec<Option<(P, Vec<Arc<T>>)>>`, the request hash, the floor and the payload hash function, and returns
`Option<Vec<VerifiedPayload<P, T>>>`. The payload is generic behind `LinkedPayload` (transaction hashes, link,
round); the variant selection of the link and round fields belongs to the payload type, which is consensus code and
is not reconstructed here. `keccak256` uses the vendored `tiny-keccak` 2.0.2 (`Keccak::v256`, features `keccak`),
from `src/node115-l1-block-number-precompile/vendor/tiny-keccak-2.0.2` with its `crunchy` 0.2.4; `Cargo.lock` gains
those two path packages and nothing else. The feature is new, so `hl-node` and `node-runtime` (which do not enable it)
are unchanged; `cargo metadata --offline --locked` still resolves both.

The test `src/net-utils/src/tcp/peer_response/replay_115.rs` builds the same 26 cases and compares every column of
`vectors.tsv` except `drops` (the scripted drop calls): outcome, length, capacity, source entries, number of hash
calls, which transactions are paired, and every transaction's strong count afterwards (a transaction the test also
holds stands for the replay's count 2). [mutations.sh](mutations.sh) applies 16 mutations (13 to the Rust function,
3 to the vectors): bounds, `None` skipped or rejected, hash check, floor on the first entry, wrapping or strict floor,
transaction count and hash checks, link not followed, the link stored as the hash. Each builds and fails the test
([mutations.log](mutations.log)).

Not modelled: the payload hash (consensus), the payload's own fields and drops, and the second caller `0x5a79730`.
`ask_peer` already takes the conversion as a closure; no hl-node code calls either yet.

## Results and limitations

- 26 cases replayed; 9/9 byte-patch controls change the observations.
- `convert_peer_payloads` reproduces 26/26 rows; 16/16 mutations fail its test.
- Behavior evidence only. No byte window, extent status or progress gate changes.
- Inference, not established: the input is the decoded list of (payload, transactions) entries going back from the
  requested hash; the link is the parent hash and the floor a lowest round. The #115 type and field names are unknown.
- Next question: the payload hash `0x57e8d40` (serializer `0x5823db0`) and the payload layout belong to consensus;
  with those, the exchange's caller `0x5862980` can be replayed end to end and hl-node can call `ask_peer` with
  this conversion.
