# RE-012 #11360 Slice 2: disconnect/reconnect, listener override limits, malformed-frame rejection, and multi-peer loopback compatibility

- Component ID: `node`, gossip stream (port 4001) and gossip RPC (port 4002).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Scope: Issue #11360 Slice 2 offline verification — wiring `override_gossip_config.json` (`n_gossip_peers`,
  `reserved_peer_ips`, live reload) and the #115 20 s chunk write deadline into the running loopback 4001
  listener, and proving differential agreement between running `hl-node` processes and interpreted #115 ELF
  code (`tools/x86_115.py`) on malformed-frame rejection, rate/capacity limits, greeting refusal tags
  (`[2]`/`[4]`/`[5]`/`[0]`), and multi-peer disconnect/reconnect failover. No captured binary was executed
  and no non-loopback network traffic occurred.

## Code changes

1. **4001 listener `GossipStartup` wiring (`src/hl-node/src/loopback_sync.rs`, `src/hl-node/src/offline.rs`):**
   - Previously `loopback_sync::serve` created `ConnectionRegistry::for_gossip(false)` without attaching
     `self.gossip_override`, so `override_gossip_config.json` (`n_gossip_peers`, `reserved_peer_ips`, and
     5 s / whole-second-mtime live reload at #115 `0x5645ad7` / `0x5a62925`) had no effect on the running
     4001 listener.
   - Added `loopback_sync::serve_with_gossip(ip, engine, Option<GossipStartup>)` (with `serve` forwarding
     `None`) and wired `OfflineNode::run` to pass `self.gossip_override` into `ConnectionRegistry::set_gossip_startup`.
2. **20.0 s chunk write timeout (`src/hl-node/src/loopback_sync.rs`):**
   - `framed()` now sets `set_write_timeout(Some(Duration::from_secs_f64(DEFAULT_WRITE_TIMEOUT_SECS)))`
     matching #115 `0x2b7a290` / `0x2ad43da` (tag 0 = 20.0 s) and `client_rpc::serve`, preventing a stalled
     peer from hanging a handler thread and pinning a `ConnectionRegistry` slot indefinitely.

## Loopback multi-peer & malformed-frame verification (`src/hl-node/tests/i11360_slice2_compat.rs`)

1. **`malformed_frames_rejected_on_4001_and_4002_without_leaking_slots`:**
   - Sends 9 malformed inputs to port 4001 (`oversized-1001`, `lz4-limit-1001`, `lz4-corrupt`, `lz4-short-hdr`,
     `truncated`, `greeting-empty`, `greeting-abci-2`, `greeting-group-2`, `greeting-id-1`) and 9 malformed
     inputs to port 4002 (`oversized-1001`, `lz4-limit-1001`, `lz4-corrupt`, `lz4-short-hdr`, `truncated`,
     `rpc-empty`, `rpc-tag-3`, `rpc-tag-99`, `rpc-blocks-short`).
   - Confirms every malformed frame closes silently without triggering 4001 `dial_back` (0 trap hits) and
     without leaking `ConnectionRegistry` or `IpSemaphore` permits (valid 4001 live stream and 4002
     `Status`/`Peers`/`ClientBlocks` immediately succeed afterwards).
   - Also verifies #115 non-1 compression marker parity (`0x2b788e0` / `0x5ab4390` treat `marker != 1` such
     as `2` as raw uncompressed payloads on both 4001 and 4002).
2. **`listener_enforces_override_gossip_config_limits_reserved_peers_and_live_reload`:**
   - Starts a real `hl-node` with `override_gossip_config.json` setting `n_gossip_peers: 2` (verifying #115
     clamps `[8, 100]` to 8) and `reserved_peer_ips: [ip(50)]`.
   - Verifies 8 ordinary peers are admitted (`[3]`), 9th ordinary peer gets `[4]` (`MaxPeersReached`),
     reserved peer `50` bypasses ordinary capacity (`[3]` for 2 streams; 3rd stream closes silently for
     `PeerAlreadyConnected`), disconnect frees a slot for peer `49`, and live-reloading
     `override_gossip_config.json` (>5 s + newer whole-second mtime) to `n_gossip_peers: 9` + reserved
     `ip(51)` immediately admits both `51` and 9th ordinary peer `52` while rejecting 10th ordinary peer `53`
     with `[4]` without restarting the node.
3. **`dialer_handles_all_refusal_tags_malformed_stream_frames_and_multi_peer_failover`:**
   - Topology A: verifies all #115 definitive refusal greetings (`[2]` `NoQuorum`, `[5]` `RateLimited`,
     `[0]` `Kind0` inconsistent greeting) are dialed once (zero 2 s retries), wait ~5 s `RETRY_DELAY`, and
     fail over through 4002-discovered validator peers to peer `64` (`[3]`) which delivers a verified block.
   - Topology B: runs a 3-node loopback cluster (`seed 71 -> middle 73 -> leaf 74`) plus hostile peer `72`.
     Hostile peer `72` accepts `[3]`, delivers verified block 1, then injects 6 distinct malformed live-stream
     frames / abrupt disconnects (`stream-truncated-block-tag0`, `stream-corrupt-lz4`, `stream-lz4-short-hdr`,
     `stream-oversized-10mb`, `stream-bad-tag-2`, `stream-truncated-eof`). Middle node `73` rejects every
     malformed frame without crashing, reconnects in ~100 ms, fails over on `[4]` via 4002 peer discovery to
     honest seed `71`, survives a restart of seed `71` with blocks 3..=4, and relays all blocks live to leaf
     `74` so all honest nodes converge to height 4 and identical `abci_root`.

## Interpreted #115 differential verification (`verify.py`)

`verify.py` replays all **35 rows** of `wire.tsv` through the pinned #115 ELF frame readers (`0x2b788e0`,
`0x5ab4390`), frame writers (`0x5ab6ce0`, `0x2b7a290`), and body codecs (`0x2ce1590`, `0x58235d0`,
`0x5aac6a0`, `0x58241f0`, `0x4eff5f0`, `0x5821aa0`, `0x232b860`) via `tools/x86_115.py`:
- **24/24 malformed frames** rejected by `hl-node` are rejected by interpreted #115 code with matching
  frame-layer (`over limit`, `lz4:Limit`, `lz4:Decompress`, `lz4:Header`, `early eof`) or codec-layer
  (`short`, `bool`, `variant`) errors (`read.tsv`).
- **10/10 valid frames** (including `marker=2` raw parity and `[2]`/`[3]`/`[4]`/`[5]` replies) decode and
  round-trip identically through interpreted #115 code.
- **1/1 silent close** (`reserved-3rd-stream-closed`) matches #115 silent disconnect.
- **3/3 #115 byte-patch negative controls** (`0x582367b`, `0x5aac6cc`, `0x4eff62a` in `controls.json`)
  mutate the emulated rows.

## Reproduce

```sh
p=research/work-items/RE-012-i11360-disconnect-limits-malformed-w2
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
python3 -B -m unittest tests.test_i11360_disconnect_limits_malformed_w2_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --test i11360_slice2_compat --test client_records_processes --test live_stream_processes --test loopback_processes
```

## Limitations

- All process tests run offline on Linux IPv4 loopback (`127.0.0.0/8`) with deterministic test validator keys.
- Live #115 peer testing (issue #11360 checklist item 7: 24-hour connection and forced reconnect against an
  external #115 peer) remains blocked on maintainer authorization for public networking and is not claimed here.
