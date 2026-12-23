# RE-001-i11390-p03-ipv4-set-debug-entries: DebugSet::entries over a BTreeSet<Ipv4Addr>, 2 windows match outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

Two windows, 1,172 bytes, 1,047 raw-equal, newly registered in `dep-rust-core-p03.json` (shape de16b97fdf):

| Window | Bytes | Raw-equal | Component / dependency | Only caller |
|---|---:|---:|---|---|
| `0x25f8b30..0x25f8d7a` | 586 | 522 | foundation / rust-core | `0x22f48a0` `<&BTreeSet<Ipv4Addr> as Debug>::fmt` (sysroot) |
| `0x50ee2b0..0x50ee4fa` | 586 | 525 | node-runtime / rust-core | `0x5431a50` `<BTreeSet<Ipv4Addr> as Debug>::fmt` (node-runtime) |

Each is a complete #115 `.eh_frame` FDE equal to the rebuilt body of
`<core::fmt::builders::DebugSet>::entries::<&Ipv4Addr, btree::set::Iter<Ipv4Addr>>` outside the 4-byte relocation
fields. `packet.py --verify` decodes every field from #115 and checks its destination, and rejects 1,044 one-bit
changes outside the fields; a clean rebuild gives the same bodies. Per window: 3 calls to
`<btree::map::Iter<Ipv4Addr, SetValZST> as Iterator>::next` whose rebuilt body is equal to the #115 callee
(`0x238be70` and `0x5138db0`, both already registered), 6 GOT calls whose slots hold `<Ipv4Addr as Display>::fmt`
(`0x16885f0`) and `PadAdapter::write_str` (`0x1686bd0`), each equal to the rebuilt function, and 7 constants (three
short separator strings and the PadAdapter vtable) equal to the rebuilt data, which lives in another codegen unit.
`packet.py` here extends the p03 packet script with that lookup of data symbols defined in other units.

## Observed, inferred, open

Observed: the bodies keep `map::Iter::next` out of line (471 bytes in #115), inline the `&Ipv4Addr` Debug forwarder
(they call Ipv4Addr Display directly), and the two copies differ only in the `next` callee address.

Inferred (build context, not a claim about the node crate graph): `next` stays out of line when its unit also
holds `LazyLeafRange::init_front` (its pre-link body is then too large to import as a second-level callee through
`set::Iter::next`), the `btree::set` unit is apart from `entries`, and the `core::net::ip_addr` unit (where rustc
places `<&Ipv4Addr as Debug>::fmt`, named after the self type) is merged with `core::fmt::builders`. The harness
gets that partition at `codegen-units = 4` with three sizing devices: module `sm` (four BTreeSet<Ipv4Addr> methods,
sizes the btree::set unit), module `fd` (eight DebugList::entries instances, sizes the builders unit) and an
`IpFill` impl on Ipv4Addr (sizes the ip_addr unit). The partition was designed with the codegen-unit simulator of
RE-012-node115-tcp-write-polls (cgusim.py); only the compiled bodies are evidence here.
Controls in `offline.log`: the same source gives 752 bytes at 16 and 5 units and 799 bytes at 2 and 3 units
(`next` inlined).

Open: the set type is fixed as BTreeSet<Ipv4Addr> by the callees; the owning struct is not named here.

## Build

Rust 1.95.0, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `-Csave-temps`, `codegen-units = 4`, no
dependencies (std only). The harness is compiled, never run.

```
sh research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_ipv4_set_debug_entries_115.py
```
