# RE-012: node #115 starts with no `n_gossip_peers`; only admission applies the 8

- Component ID: `node-runtime` (issue #3927, task RE-012). Resolves the two model divergences recorded
  by [RE-012-node115-gossip-config-field-types](../RE-012-node115-gossip-config-field-types/README.md).
  Question: where does #115 fill in the gossip peer count of 8, and what does startup store in
  `GossipConfigInner.n_gossip_peers`? This packet also answers the open count fallback of
  [RE-012-node115-gossip-startup-roots](../RE-012-node115-gossip-startup-roots/README.md).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: derived on repository `c9486241ed`, re-verified after rebasing onto
  `296f48a53a`. New code is MIT; no external or unlicensed source was used.
- Claim status:
  - **Observation:** the route CFG, the emulated stored bytes, the emulated thresholds, the reload
    move and the census. `verify.py` re-derives all of them.
  - **Inference:** that the `+0x120` frame value is the startup config enum, with variant tag 1 for
    the fixed config followed by `GossipConfigInner`. Basis: the field offsets of the Debug formatter
    `0x5656a20`, and the root-length read at `0x5645453` that feeds the empty-roots assertion
    `0x92a75d`.
  - **Unknown:** readers of the count that do not clip to 8..100 (see the census limit).
- Scope included and excluded:
  - Included: startup `0x5644fd0..0x5645ffb`, from entry to `0x5645449` on the explicit and built-in
    routes. The admission threshold block `0x5a62b6f..0x5a62ba1` and `0x5a62c23`. The reload move
    `0x57d3140..0x57d317b`. A census of all `.text` FDEs.
  - Excluded: the override-file route of startup (its count is the decoded Option, moved verbatim).
    What admission does with the threshold after `0x5a62cdd` (see
    [RE-012-node115-connection-count-threshold](../RE-012-node115-connection-count-threshold/README.md)).
    The clipping diagnostic's text and delivery.

## Result

| Site | Observation | Meaning |
| --- | --- | --- |
| Startup routes | Chain table `0x9287b4` at `0x56454a6` sends bytes 0..3 to `0x56454a8`, `0x5645b1a`, `0x5645b41`, `0x56454a8`. The explicit arm `0x56453e4` has the single predecessor `jno 0x56453e4` at `0x5644ffc`. The Sandbox and Testnet arms join at `0x5645b6d`, and `0x5645408` has exactly the predecessors `0x5645405` (explicit) and `0x5645b94` (built-in). The stored chain byte (`0x564542d`, `bpl`) has the single definition `0x5644fe1 mov ebp, esi`, the caller's second argument. | Only Sandbox and Testnet have built-in roots; Local and Mainnet go to the missing-file error. |
| Startup value | Running the target bytes from `0x5644fd0` to `0x5645449` on four routes (three explicit roots, an explicit empty vector, Sandbox, Testnet) stores the same shape every time. Variant tag `[rsp+0x120] = 1`. `n_gossip_peers` tag `+0x0 = 0`, with the payload `+0x8` unwritten. Roots `+0x10` = (cap, ptr, len) of the moved vector, or of the built-in words `54.95.235.126` / `13.231.133.202`, `54.249.160.165`. Reserved set root `+0x28 = 0` and length `+0x38 = 0`. `try_new_peers` `+0x40 = 1`, `split_client_blocks` `+0x41 = 0`, chain `+0x42` = the argument byte. | **The fixed config has `n_gossip_peers = None`, not `Some(8)`.** |
| Admission `0x5a62b6f` | Fourteen emulated vectors. Tag 0 always reaches the store of 8 at `0x5a62c23`, whatever the payload (0, 500, 2^64-1). Tag 1 yields `min(100, max(8, x))` for x in {0, 1, 7, 8, 9, 10, 99, 100, 101, 2^63, 2^64-1}. Only `je 0x5a62c23` at `0x5a62b73` reaches the store of 8. The clipping branch `0x5a62ba1` is taken exactly when the value changes. | `None` → 8; `Some(x)` → `x.clamp(8, 100)`. |
| Reload `0x57d3140..0x57d317b` | `mov rax, [rsp+0xc0]` → `[rbx+0x40]`, then four `movups` from `rsp+0x80..+0xc0` to `rbx+0x0..+0x40`. | The decoded Option is moved as is; reload fills in nothing. |
| Census | 30,427 `mov r32, 8` sit on instruction boundaries in `.text` FDEs. Seven have a `0x64` operand within six instructions before to eight after. Only `0x5a62b81` also has both clamp moves (`cmova`/`cmovae` and `cmovb`/`cmovbe`). | This clip shape occurs once in `.text`. |

So #115 keeps `n_gossip_peers: Option<usize>` everywhere and applies 8 only when admission reads it.
`root_node_ips` holds 4-byte `Ip(..)` words, unfiltered and in order.

## Reproduce

```
python3 research/work-items/RE-012-node115-gossip-peer-count-option/verify.py          # checks records.json
python3 research/work-items/RE-012-node115-gossip-peer-count-option/verify.py --write  # regenerates it
(cd research/work-items/RE-012-node115-gossip-peer-count-option && sha256sum -c MANIFEST.sha256)
cd src/node-runtime && cargo +1.95.0 test --locked --offline --test gossip_peer_count_option
```

`verify.py` pins two inputs by digest: the flow engine of
`RE-012-node115-startup-join-input-sources/verify.py` (`12fb39c4...cadf07`) and the field-types
`records.json` (`aafb659e...6f110`). It authenticates the target, then runs the shared interpreter
`tools/x86_115.py` on the target bytes. On the built-in route three calls are served by stubs:
allocation `0x64df480` (bump pointer), the regular-file test `0x64e0950` (false) and free `0x64df4a0`.
Ten corruption controls must each be rejected for their stated reason:

- the explicit arm leaves a nonzero count tag
- the built-in arm stores tag 1
- `split_client_blocks` is set
- the chain is stored elsewhere
- an absent count gives 7
- the lower clip is 9
- the upper clip is 99
- `cmovae` becomes `cmova`
- the tag test compares with 1
- the reload copies from `rsp+0xb8`

Runtime is about 20 s.

## Evidence

- `verify.py`: needs `capstone`, `tools/x86_115.py`, `tools/fde_extents.py` and the two pinned inputs.
- `records.json` (generated): routes, per-route frame bytes and decoded fields, admission vectors, reload
  instructions, census counts and control outcomes.
- `MANIFEST.sha256`: sha256 of `README.md`, `verify.py`, `records.json`.

## Implementation and comparison

- `src/node-runtime/src/gossip_config.rs`:
  - `GossipConfigInner.root_node_ips` is now `Vec<RootNodeIp>`, and `n_gossip_peers` is
    `Option<usize>`.
  - `default_for_chain` stores `None`, as the startup bytes do.
  - `effective_peer_limit()` is `map_or(8, |n| n.clamp(8, 100))`, the admission site.
  - `root_ips()` yields the addresses for consumers.
- `gossip_config/file.rs`: `into_snapshot` moves all six fields, like the 0x48-byte reload move.
  Before, it replaced an absent count with 8 and rebuilt the roots.
- Consumers changed with the type:
  - `peer_sync.rs`, `peer_sync/candidates.rs`.
  - `hl-node` `cli.rs` and `peer_loopback.rs`.
  - The loopback `PeerTable` cap, a model policy with no #115 site, keeps its previous behaviour
    through `unwrap_or(8)`.
- Tests:
  - `tests/visor_read.rs` now expects
    `root_node_ips: [Ip(127.0.0.1)] ... n_gossip_peers: None`.
  - Tests that set or compare the two fields use the new types: `connection_limits`,
    `gossip_candidates`, `gossip_config_decode`, `gossip_file_reload`, `gossip_live_reload`,
    `gossip_rpc`, `gossip_startup` and `runtime_integration` in node-runtime, and `gossip_checkpoint`
    and `nonvalidator_startup` in hl-node.
  - `research/work-items/RE-012-node115-gossip-child-verified/driver.rs` sets `Some(100)`. Its
    manifest was refreshed. Two rebuilt clients replay that packet's 1,392 cases with its committed
    input and output digests and `cases.tsv`. Its compiled bodies (`rebuilt.hex`, 3,209 bytes) are
    unchanged. Its `verify.py` already fails at the base commit on `drift records.json`: the records
    embed hashed symbol names that change with any `node-runtime` edit. After this change it stops
    earlier, at `alias callers`, because the two callers of the shared `binary_search_by` body now
    name the same alias.
- `tests/gossip_peer_count_option.rs` reads this packet's `records.json` and checks the model
  against it:
  - all 14 admission vectors, including which values take the clipping branch;
  - every emulated startup route through `GossipStartup::resolve`: a count of `None`, the flags, the
    empty set, the chain, the roots in order, and the `Ip(..)` Debug. The empty vector is rejected
    by the model; in #115 it reaches the assertion at `0x5645dce`.
  - that a decoded file keeps an absent count absent and a present count present.

## Results and limitations

- Established: startup's fixed config stores no count; admission is the only 8..100 clip in `.text`
  and stores 8 for an absent count; reload moves the decoded count unchanged.
- The census finds the clip shape only. A reader that uses the count without clipping, or applies a
  default in another form, would not be found. The admission branch after the threshold store is
  cited, not re-derived.
- Emulation covers the listed vectors on the shown routes. Calls are stubbed, and the override-file
  route is not run.
