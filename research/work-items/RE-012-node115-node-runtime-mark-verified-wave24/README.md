RE-012 node 115 node-runtime child stream verification flag (mark_verified), wave 24
=====================================================================================

Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the captured binary is read as data.

**Result:** one compiled body equals the complete node 115 FDE 0x4fac470..0x4fac699 (553 bytes) outside its four-byte
relocation fields: 509 bytes lie outside those fields and none differ. The nine external destinations pair one-to-one
with those of the model and the LSDA call-site tables are equal (offline.log). The body is equal at 6, 8 and 16 codegen
units and differs at 1 to 5 units, where the model inlines differently (sizes 927, 529, 304, 553 with other bytes, 304).
The recorded build uses 16 units.

| address | bytes | role | model function | component |
| --- | ---: | --- | --- | --- |
| 0x4fac470 | 553 | logs the 27-byte literal "marking node_ip as verified" with the IPv4 under the writer mutex, releases it, then sets the verified byte of the row under the peer table write lock | nb::mark_verified | node-runtime |

Observations (from the target bytes)
------------------------------------
- Arguments: RDI points to the peer table Arc, ESI is the IPv4 address, RDX points to the writer Arc.
- 0x4fac48e locks the parking_lot mutex at writer+0x10 (contended path through GOT 0x5bb59d0 with the None timeout
  niche 1,000,000,000). 0x4fac4c0 calls 0x4e40010 directly with a 12-byte return slot at rsp+0x2c, the writer data
  at +0x18 and a (&str, Ipv4Addr) tuple at rsp+0x10. 0x4fac4c9 releases the mutex before 0x4fac4e1 takes the
  RwLock write lock (state 0 -> 8) at table+0x10.
- The table holds an L1Map: word +0x18 equal to i64::MIN selects the B-tree (root +0x20, height +0x28; 4-byte keys at
  node+0xb8 compared byte-swapped, 16-byte values), otherwise the VecDeque (cap +0x18, ptr +0x20, head +0x28, len +0x30)
  searched through 0x57fafd0 (VecDeque::binary_search_by) with 24-byte rows. A hit writes 1 at value+8 (0x4fac629).
- Only callers: GOT slot 0x64e7340, called at 0x2ad032c (in 0x2accee0) and 0x2ad4354 (in 0x2ad0db0, RE-001 proved
  node-runtime, node/src/connections.rs:224). The behaviour is described in RE-012-node115-gossip-child-verified.

Model (model/, Rust 1.95.0, release, thin LTO, overflow checks, 16 codegen units, jemalloc)
-------------------------------------------------------------------------------------------
- up: L1Map copied from src/node115-base/src/l1_map.rs (get_mut only), the writer state Liner (stand-in layout) and a
  small Line trait.
- nb: mark_verified plus the line writer write<T: Line>(&mut Liner, T) -> NaiveDateTime, a private generic marked
  inline(never) as an opaque stand-in for 0x4e40010. Its body is not compared here.
- Two source facts change the bytes: (1) the writer must be private to the caller crate. As a pub function of nb or up
  it gets default visibility and the call goes through the GOT; node 115 calls 0x4e40010 directly. (2) Locks are
  parking_lot 0.12.3; the std locks of the behavioural reconstruction give other code.

Inferences and unknowns
-----------------------
- Row is a stand-in: 16 bytes with the flag at +8 (connection_count: usize, verified: bool). Names are descriptive.
- The tuple's second element is modelled as Ipv4Addr. The node reconstruction logs RootNodeIp::Ip(ip). The caller-side
  bytes are the same only if that type is a 4-byte value with no tag store, which this window cannot tell apart.
- 0x4e40010 is already registered as a differing-callee copy of 0x476f710 (node115-dcopy-4e40010). Nothing here
  changes that entry.

Reproduce
---------
    python3 -B verify.py --check                     (re-derive records.json from bodies.bin and the target)
    python3 -B verify.py --build /path/dir --check   (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey  (all eight unit counts)
