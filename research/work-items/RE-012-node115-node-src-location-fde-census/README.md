# RE-012: node #115 `node/src` Location-anchored FDE census (node-runtime identity denominator, lower bound)

- Component ID: `node-runtime` (issue #3927, `identity` gate)
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 B)
- Claim status: observation (Location records, xref sites, FDE extents); inference (crate ownership of a referencing FDE); unresolved (unanchored node functions)
- Scope: every `core::panic::Location<'static>` whose file string begins `node/src/`, and every `.text` FDE that references one directly. Excluded: byte identity, call-graph closure, unanchored functions.

## Bounded question

Which `.text` FDEs of #115 provably contain code from the `node` crate, so that the node-runtime identity gate has a measured, binary-backed set of function windows instead of an unmeasured denominator?

## Reproduce

```sh
p=research/work-items/RE-012-node115-node-src-location-fde-census
(cd $p && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 $p/census.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_node_src_location_fde_census_115
```

Static only (Python 3, capstone 5.0.7, repo `tools/elf_index.py` and `tools/fde_extents.py`); the captured binary is read, never executed. `--write` regenerates [records.json](records.json).

## Method

1. `.rela.dyn` `R_X86_64_RELATIVE` entries whose slot lies in `.data.rel.ro` and whose addend lies in `.rodata` are read as 24-byte `Location` records `[file_ptr, file_len, line u32, col u32]`; a record is kept when the file string starts `node/src/` and ends `.rs`.
2. `.text` is scanned for `REX.W(R) 8d /r` with ModRM `mod=00 rm=101` (`lea reg,[rip+disp32]`); a hit whose target equals a kept record is a candidate site.
3. Each candidate is placed in its innermost containing `.text` FDE (decoded by `fde_extents`), and that FDE is swept with capstone; the site must decode as a `lea` instruction boundary or it is rejected.
4. FDEs are classed `runtime` (only non-consensus `node/src/*.rs` files), `consensus` (only `node/src/consensus/**`) or `mixed`.

## Results

| Measure | Value |
| --- | ---: |
| `node/src` Location records / files | 457 / 38 (21 non-consensus) |
| Records with a confirmed `.text` lea xref | **457 / 457** |
| lea sites (rejected) | 612 (0) |
| Anchored FDEs, all `node/src` | 151 FDEs / 692,148 B |
| **node-runtime: runtime + mixed FDEs** | **99 FDEs / 511,574 B** (97 runtime 478,838 B; 2 mixed 32,736 B) |
| consensus-only FDEs (consensus component) | 52 FDEs / 180,574 B |
| Data (`.rela.dyn`) references to the 457 records | 0 |

Per-file Location counts agree with `RE-002-i3929-release-panic-location-census` (e.g. `node/src/node.rs` 57 sites / max line 1,030; `node/src/hl_node.rs` 81 / 494). FDEs per non-consensus file: `node.rs` 19, `hl_node.rs` 18, `startup.rs` 10, `gossip_config.rs` 10, `connections.rs` 9, `gossip_rpc_client.rs` 8, `nv_stream.rs` 7, `evm_kvs.rs` 6, `node_port.rs` 5, `visor_time_lock.rs` 4, `gossip_rpc.rs` 4, `channel.rs` 3, `abci_latency_sampler.rs` 3, two each for `local_abci_state.rs`, `abci_stream.rs`, `artifact.rs`, `group_and_seq_sampler.rs`, one each for `utils.rs`, `firewall_ips.rs`, `stream_msg.rs`, `aux.rs` (an FDE may count under several files).

### Identity accounting against this set

Exact-extent first-party windows already in `research/byte-windows.json` (`matched_window_overlap` in records.json; 0 partial overlaps):

- runtime/mixed: **10/99** anchored FDEs are compared windows (9 registered under component `node-runtime`, 1 under `abci`): `0x2a64130`, `0x2b905a0` (`listen-bind`), `0x2ac9c40`, `0x2ac9cb0`, `0x2cac980`, `0x2cac9f0` (`runtime-result` expect shims for `hl_node.rs:322` "invalid generated wallet key" and `hl_node.rs:214` "could not parse action"), `0x2af6530` (`gossip-startup-error`), `0x4e09ab0` (`replica-stream`), `0x564a680` (`abci-restore-unwrap`; registry component `abci`, although its Location is `hl_node.rs:346` in the node crate, so it is not node-runtime credit), `0x5655de0` (`w8-node-runtime`).
- consensus-only: 2/52 (`0x4d3e1a0`, `0x5a71e20`).
- **89/99 runtime/mixed anchored FDEs have no compared window.** The 40 node-runtime windows in `RE-012-node115-stream-c-byte-matches` and `RE-001-node115-first-party-byte-census` are panic-free `fmt`/`Visitor::expecting` leaves outside this set.

`census.py` rejects a run in which a recorded match has disappeared from `byte-windows.json` or a partial overlap appears; windows added later are reported, not rejected. This census does not set `total_function_windows` (it is a lower bound).

Correction: an earlier revision of this README (commit 4c1f34105) stated 0/99 compared windows and a 139-FDE lower bound; both figures were wrong (census.py then checked only two packets, not `byte-windows.json`) and must not be cited. A later revision also described an uncommitted rustc re-check of the `runtime-result` expect shims; it was removed because no source or log for it is in this packet. Those windows stand on their own registering packet.

## Controls

`census.py --self-test` re-derives the census and rejects 7/7 corruptions: dropped FDE, altered runtime total, altered body SHA-256, altered class, shifted site address, altered per-file FDE count, and a one-bit change to the target (digest check).

## Limitations

- Lower bound only. `node` functions with no panic or `#[track_caller]` site, and node code inlined without its Location, are not found; the full `node` crate denominator remains unmeasured, and the `identity` gate stays false.
- A referencing FDE may belong to another crate that inlined `node` code (generic instantiation or LTO inlining); ownership is inferred from the Location, not from symbols.
- FDE extents are unwind ranges, not validated function boundaries; split hot/cold parts are separate FDEs.
- Accounting uses `research/byte-windows.json` as the compared-window record.
- Only `lea` with REX.W/REX.WR is scanned; other forms produced zero extra data references here, but a non-lea code reference would be missed.

## Next question

Which of the 89 unmatched anchored runtime FDEs are small enough for relocation-qualified leaves (smallest unmatched first: `0x2cbfc40` 197 B `startup.rs:355`, then `0x5a6d200` 389 B `node.rs:964`)? Then extend the denominator through the direct call edges of the anchored set.
