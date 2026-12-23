RE-002 node #115: firewall BTreeSet<&Ipv4Addr>::retain step (alloc ExtractIfInner::next)

Result: the node #115 function at 0x51eab50..0x51eacea (410 bytes, one complete .eh_frame FDE) equals the
Rust 1.95.0 ThinLTO build of this packet outside its 2 relocation fields. It has no exception table. Both operands
resolve consistently: the GOT slot 0x64eb298 holds 0x4d56a00 (the firewall lookup) and the direct call goes to
0x4d31a70, the BTreeMap remove_kv_tracking already registered by dep-rust-alloc-01 for the same key type.

Observations (offline.log, records.json)
- 0x51eab50 is alloc::collections::btree::map::ExtractIfInner<&Ipv4Addr, SetValZST, RangeFull>::next with the
  BTreeSet::retain predicate inlined: node layout parent +0, eight-byte keys +0x08, parent_idx +0x60, len +0x62,
  edges +0x68, so the set holds references (BTreeSet<&Ipv4Addr>), and the predicate reads the u32 behind each key.
- The predicate calls 0x4d56a00 through the GOT with (&Firewall, Ipv4Addr) and removes the element when the
  Option<bool> result is not Some(false) (test al, al; jne remove).
- Codegen-unit sweep (offline.log): ExtractIfInner::next is inlined at 1 and 2 units and is 410 bytes with a GOT
  call at 4, 6, 8 and 16 units. The packet builds with 6.
- One-crate control (offline.log): with the lookup defined in the same crate, rustc calls it directly (e8) and the
  function is 411 bytes, so it does not match. The GOT call needs the lookup in an upstream crate.

Inferences
- Owner: the caller 0x4d56d10 is the node firewall mismatch check (node/src/firewall_ips.rs, see
  RE-012-i3927-firewall-gossip-quorum-emulation-115 and src/node-runtime/src/firewall.rs), so the window is
  registered under node-runtime with dependency rust-alloc. The code itself is standard-library generic code.
- The GOT call means 0x4d56a00 lives in a crate upstream of the one that instantiated retain. Which crate that is,
  is not established here.

Stand-ins (not claimed as #115 source)
- up/src/lib.rs: Fw and Fw::lookup are a stand-in with the same signature; only its call ABI matters here.
- bin/src/main.rs: the retain call site shape (difference of two BTreeSet<Ipv4Addr> collected as references, then
  retain with a closure capturing &Fw).

Reproduce
  python3 -B research/work-items/RE-002-node115-alloc-p04-firewall-retain/rebuild.py            (replay from bodies.bin)
  python3 -B research/work-items/RE-002-node115-alloc-p04-firewall-retain/rebuild.py --build DIR (rebuild and compare)
  python3 -B research/work-items/RE-002-node115-alloc-p04-firewall-retain/offline.py DIR > offline.log
  python3 -B -m unittest tests.test_node115_alloc_p04_firewall_retain

The comparison reuses RE-001-node115-alt-l1map-rows/rebuild.py. Static only: nothing is executed from #115.
