# RE-012-i3911-peer-ask-producer: which peers #115 asks before the SelectOk poll (0x5b311b0)

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `842bc1ef86`
- Claim status: observation (replayed #115 bytes) and an implementation tested against it:
  `peers_to_ask` and `ask_peers` in `src/net-utils/src/tcp/peer_response.rs` (feature `peer-response`) reproduce
  all 21 rows.
- Scope included: `0x5b311b0..0x5b315ae` (FDE, 1,022 B, 230 instructions), the producer that builds the vector of
  boxed exchange futures, and static checks on its only caller `0x5a79730` (call at `0x5a7a262`). A scan of every
  `e8` in `.text` finds no other call to it.
  Excluded: the byte-level rebuild of the producer and of `0x5a79730`, which belongs to lane i3926
  ([RE-008-i3926-rpc-producer-5b311b0](../RE-008-i3926-rpc-producer-5b311b0/README.md) registers this window). This
  packet adds behaviour evidence only. Also excluded: the consensus types of the records and captures, the
  re-collection `0x5ad7af0`, and the unwind paths. No byte window or progress gate changes.

## Question

[RE-012-i3911-peer-select-ok](../RE-012-i3911-peer-select-ok/README.md) left open who builds the vector that
`SelectOk::poll` (`0x5862980`) drives, and how many peers it asks. What does the producer select, and in what order?

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-peer-ask-producer/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features peer-response --lib peer_response
bash research/work-items/RE-012-i3911-peer-ask-producer/mutations.sh   # from the clone root
```

`verify.py` needs only the Python 3 standard library. It runs `tools/x86_115.py` on the pinned bytes, offline, and
the binary is never executed. The output is in [offline.log](offline.log).

## Evidence

**Caller (static, checked by `verify.py`).**
- `0x5a79730..0x5a7b155` is the only function that calls the producer (`call` at `0x5a7a262`). Its source Locations
  name `node/src/consensus/rpc.rs` and `server.rs` (see the i3926 packets).
- The caller builds the iterator at `rsp+0x80`. The same pointer, `[rbx+0xb8]`, goes to both `+0x20` (the filter
  context) and `+0x30`. `rbx+0xc0` goes to `+0x38`. The take limit is `+0x28` = **2**, written by
  `mov qword [rsp+0xa8],2` at `0x5a7a23e` (bytes `48c78424a800000002000000`).
- After the call, a zero length (`+0x138`, tested at `0x5a7a275`) jumps from `0x5a7a278` to `0x5a7a4d6`. That path
  frees the vector, sets `r14b = 0x12` at `0x5a7a505`, and skips the re-collection `0x5ad7af0` and the SelectOk poll
  `0x5862980`.
- The same function loads the 20-byte string `rpc_client_get_peers` (`0x93b24d`) at `0x5a7a172`. It is recorded
  here only; its role is not established.

**Harness.** Only `0x5b311b0` runs as #115 code. The following are scripted, with their inputs recorded:
- the allocator (slot `0x64df480` resolving to `0x6355830`, size in `rdi`);
- the sized free (slot `0x64df4a0` resolving to `0x635de30`);
- `memcpy` (slot `0x64df508`, GLOB_DAT);
- the vector grow `0x5963a10`, which doubles with a minimum of 4 and copies;
- the allocation-error handlers `0x141e251` and `0x141e264`, which no case reaches.

The input is a vector of 20-byte records. Each label stands for one distinct record, and `S` is the record at
context `+0x20..+0x34`. `S0`, `S15`, `S16` and `S19` differ from `S` in byte 0, 15, 16 or 19 only. The records are
listed in [records.json](records.json).

**Observations (21 cases, [vectors.tsv](vectors.tsv)).**
- **Filter before take.** A record equal to `S` in all 20 bytes is skipped and does not use up the limit (the
  16-byte `pcmpeqb` plus the 4-byte `movd` compare at `0x5b31206..0x5b3122f` and `0x5b31369..0x5b313a0`). A record
  that differs from `S` in any one byte, including byte 16 or 19, is kept. For example, `S,A,B` with limit 2 yields
  `A,B`.
- **Order and duplicates.** Records keep their input order. Repeated records are kept: `A,A,B` yields `A,A`.
- **Limit.** The limit is decremented before each scan (`0x5b311ee`, `0x5b31366`). With limit 0 nothing is read.
  With the caller's 2, at most two futures are built. Limits 1, 4 and 5 behave the same way, and limit 5 grows the
  vector once (4 to 8).
- **Futures.** Each selected record gets a fresh 0x2a00-byte allocation holding:
  - `+0x00`: the word from iterator `+0x30`;
  - `+0x08..+0x30`: the 40 bytes at iterator `+0x38`;
  - `+0x29d0`: the record;
  - state byte `+0x29f8`: 0, the unresumed state.

  No future is polled. The vector starts with capacity 4 (a 32-byte allocation).
- **Empty result.** With no record selected the output is `{cap 0, ptr 8, len 0}` and nothing is allocated.
- **Input buffer.** It is always freed with `capacity * 20` bytes, except at capacity 0. This includes records left
  unread.
- **Coverage.** 177 of 230 instructions executed. The other 53 are the allocation-failure and unwind paths
  `0x5b314d2..0x5b315a8`.

Byte-patch controls (`--self-test`), each changing the observations:

| Control | Site | Cases changed |
| --- | --- | ---: |
| first scan keeps equal records (`jne` to `je`) | `0x5b3122f` | 18 |
| later scans keep equal records (`jne` to `je`) | `0x5b313a0` | 12 |
| no limit decrement before a later scan (`dec r13` to `nop`) | `0x5b31366` | 5 |
| compare only the first 16 bytes (`pand` to `movdqa`, both scans) | `0x5b31221`, `0x5b31392` | 2 |
| later futures start in state 1 | `0x5b31408` | 11 |

## Implementation and comparison

`src/net-utils/src/tcp/peer_response.rs` (feature `peer-response`) adds:
- `PEERS_ASKED = 2`;
- `peers_to_ask(candidates, own, limit)`, which applies `filter(!= own)` and then `take(limit)`, keeping order and
  duplicates;
- `ask_peers(candidates, own, ask)`, which builds one unpolled ask per selected peer, in order, and returns
  `first_peer_response` over them. It returns `None` when no peer is selected, which is the caller's skip at
  `0x5a7a278`.

The test `src/net-utils/src/tcp/peer_response/ask_producer_115.rs` reads `vectors.tsv`:
- For all 21 rows it compares `peers_to_ask` with the row's limit.
- For the 17 rows with the caller's limit 2 it also checks `ask_peers`. The asks must be built in the produced order
  and not polled before the select is polled. The result must be `None` exactly when #115 returns an empty vector.
  Otherwise the first ask answers.

[mutations.sh](mutations.sh) applies 10 mutations. All 10 build and fail the test ([mutations.log](mutations.log)):
- take before filter, keeping `own`, deduplicating, limits 3 and 1, reversed asks, and `Some` for an empty
  selection;
- three mutations of the vectors.

## Results and limitations

- 21 cases replayed, and 5/5 controls change the observations. Rust reproduces 21/21 rows for `peers_to_ask` and
  17/17 for `ask_peers`, and 10/10 mutations fail the test.
- Behaviour evidence only. There is no byte window, extent status or progress gate change.
- Inference, not established: the 20-byte records are validator addresses and `S` is the node's own. The context
  object at `[rbx+0xb8]`, the word and the 40-byte capture belong to consensus (lane i3926). What `r14b = 0x12`
  produces on the empty path, and the role of `rpc_client_get_peers`, are not established.
- hl-node does not yet call `ask_peers`. Its validator RPC path, the consensus payload layout and the hash
  `0x57e8d40` stay with lane i3926.
- The packets `RE-012-i3911-peer-select-ok` and `RE-012-i3911-peer-response-conversion` pin `peer_response.rs`.
  Their pins were refreshed after their replay tests and mutation scripts were re-run, and both `mutations.log`
  files are unchanged.
