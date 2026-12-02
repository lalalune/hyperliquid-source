# Per-book owner target snapshot

Partial HL115-093, RE-006. Target: release 115, Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. [#2241](https://github.com/lalalune/hyperliquid-source/pull/2241) covers the outer selected/all-book dispatch. Its [optional post-step](../RE-001-node115-post-broadcast-targets/README.md) concerns a separate collection. [Sorted-set read side](../RE-006-node115-sorted-set-read-side/README.md) describes an additional caller of the slot iterator, and [single-order cancellation](../RE-006-node115-match-tif-cancel/README.md) proves the OID lookup and owner check. The missing connection was which live slab slots this wrapper visits before invoking that existing single-order operation.

## Recovered path

Both selected and all-book paths copy the 20-byte owner and call 0x23e33b0 with EDX=1 (0x22f20b6 and 0x22f2109). The wrapper looks up that owner in book+0xe8. Its tree arm compares 20-byte keys at node+0x3d0, with an 88-byte value stride, node count at +0x4ae and children at +0x4b0. Its flat arm calls 0x24c6ea0; a hit and in-range logical index select the wrapped 112-byte row's +0x18 value. Missing keys return before constructing targets.

At 0x23e3521 the wrapper passes that value and book+0x80 to 0x23f64c0. Mode one selects 0x22ba390. In the slab-backed arm the slot is checked against arena+0x10, multiplied by 272 and rejected when the entry tag equals 2. 0x22ba72c..72f and 0x22bab55..b5e take the qword at live slot+0xf0. The materialization sorts qwords, including the unsigned short path, and returns a separate tree descriptor. 0x23e3596 iterates it, 0x23e35b0 loads the yielded qword, and 0x23e35c8 passes it as the OID to the existing single-order routine along with the original owner. Thus later slab mutation occurs after the target snapshot. At exhaustion, nonzero mode calls the map removal at 0x23e3608 and disposes the returned entry when present. A present owner with no targets still reaches this branch.

## Runtime scope

The existing integrated Book models live resting slab entries. Its per-owner slot set now supplies both the existing open count and the OID snapshot for those entries. The ordinary insert and common full-unlink paths maintain the index; partial fills retain membership. The existing OID/owner cancellation path is reused. The implementation uses a logical map and a single owner slot set. The native owner's additional 224-byte record stream, raw hybrid-map allocation/rebalancing, and effects outside the resting-order projection remain open.

## Reproduce offline

From the repo root, using Rust 1.95, Python 3.12, and Capstone 5.0.7:

```sh
python3.12 research/work-items/RE-006-node115-owner-target-snapshot/verify.py
python3.12 research/work-items/RE-006-node115-owner-target-snapshot/compare.py
cargo test --locked --offline --manifest-path src/node115-orderbook/Cargo.toml
```

A separate SQLite ledger checks public Book outputs after each deterministic insert, single removal and whole-owner visit. Big-endian 8-byte keys retain unsigned order in SQLite. The regression covers partial fills and cross-owner slab reuse. The original program was read statically.
