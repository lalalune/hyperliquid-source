# RE-011 · tokio Timeout poll of the evm-rpc forwarder response read in node #115 (#3922)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

Five uncompared `.text` FDEs now have a same-length compiled comparison window, each equal
outside relocation fields (4,684 B, 4,258 B raw-equal, 4 distinct bodies):

| Start | Bytes | Function | Only caller |
|---|---:|---|---|
| `0x16fbea0` | 1655 | `<tokio::time::Timeout<hyper::body::to_bytes(&mut Body) future> as Future>::poll` | evm-rpc forwarder poll `0x17480e0` |
| `0x16f6a00` | 448 | `tokio::time::timeout::<to_bytes future>` | evm-rpc forwarder poll `0x17480e0` |
| `0x2b14010` | 448 | same body as `0x16f6a00` | node-runtime `0x2cb37d0` |
| `0x2b69280` | 1643 | `Timeout<to_bytes future>::poll`, the 1643 B form (256-unit build) | node-runtime `0x2ae7fd0`, `0x2cb37d0` |
| `0x2e6f390` | 490 | `Arc<T>::drop_slow` of the harness `T` (a hyper value holding a `HeaderMap`) | no direct caller found |

Attribution: upstream code, not first-party credit. The four tokio 1.53.1 generics are
`dependency = "vendored-crates"` (MIT); `0x2e6f390` is `dependency = "rust-alloc"` with component
`foundation` (its `T` is not proven). Component of the others is the caller's: evm-rpc for the first
two, node-runtime for `0x2b14010` and `0x2b69280`. The future type of `0x2b14010` is not proven: its body equals the `timeout::<to_bytes>`
build, and its caller is not modelled here. No gate changes.

## What the build shows (observation)

* Harness: the `RE-011-i3922-forwarder-response-drops` harness (tokio 1.53.1, hyper 0.14.16,
  bytes 1.11.1, http 0.2.12) plus module `md6`, which builds `timeout(5 s, hyper::body::to_bytes(&mut body))`
  and polls it through a never-inlined generic `poll_t`. One profile override:
  `[profile.release.package.h174d300] codegen-units = 4`.
* With the harness default (256 units for the crate) `Timeout::poll` is 1643 B, the length of the
  node-runtime copy `0x2b69280`; with 4 units it is 1655 B, the length of the evm-rpc copy. The
  matcher is given both builds and keeps the best candidate per FDE. In the scratch sweep 8, 16, 32 and 64 units gave 1643 B and 1 and 2 units
  inlined it. offline.log has the 256-unit control; the scratch sweep is not in offline.log.
* The 1643 B form keeps `first.remaining() + second.remaining() + size_hint().lower()` in one block;
  the node and the 4-unit build duplicate the overflow-checked add into both predecessors.
* Reference status (census.json): `0x16fbea0` has 17 callee-equal, 5 data-equal, 4 panic Locations
  equal below the crate path and 2 jump tables equal; 2 callees differ (`poll_delay` `0x5ce94c0` and
  `drop_in_place::<bytes::Shared>` `0x161bbf0`), so it is a compiled match with differing callees, not
  relocation-qualified. Each 448 B copy has 1 differing callee (`scheduler::Handle::current` `0x5cf2b50`).

## Matcher change

`match.py` is the `RE-002-i3922-openssl-bio-new` matcher with two changes. (1) PC32 relocations inside
a referenced data object (switch jump tables) are checked: every entry, read from the target, must
resolve to the same text-section base, and that base must be an FDE start; the status is
`jump-table-equal`. Before this change the matcher refused `0x16fbea0` on its jump table at `0x47d534`
(offline.log, negative control 1). (2) `packet.json` may give a per-window `components` map.

## Reproduce

    cd research/work-items/RE-011-i3922-forwarder-timeout-poll/harness
    CARGO_TARGET_DIR=$TGT RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    (and again into $TGT256 with the profile override removed)
    cd .. && python3 match.py --generate $TGT/release/deps $TGT256/release/deps --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-011-i3922-forwarder-timeout-poll

The crates come from the cargo cache of the forwarder-response-drops harness. All numbers are in
[offline.log](offline.log).
