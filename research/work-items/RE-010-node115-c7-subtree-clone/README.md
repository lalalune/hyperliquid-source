RE-010 node 115: the out-of-line value clone of BTreeMap<[u64; 4], C7> (0x51f9480)
=====================================================================================

Node 115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3915.

Result
------

One new window. The derived Clone at 0x51f9480 (499 B, complete .eh_frame FDE) equals the Rust 1.95.0 ThinLTO
function `<C7 as Clone>::clone` built here, outside its 13 relocation fields. The exception table and the referenced
panic location (alloc/src/collections/btree/map.rs:306:46) are equal and every operand resolves consistently
(records.json). This is relocation-qualified, not a linked identity.

Observations
------------

- Callers: only BTreeMap<K, V>::clone::clone_subtree 0x5235990 (two calls, 0x5235aa0 and 0x5235d27; offline.log).
  That function is already registered by RE-001-node115-alloc-l1map-set-clone-subtree, whose label names
  0x51f9480 as its unregistered value clone. It is not registered again here.
- The clone calls the L1Map halves out of line: BTreeMap clone_subtree 0x521d7f0 and VecDeque clone 0x5834f80, both
  registered. 0x521d7f0's label names the map key and value types used here ([u8; 20], (u64, Option<bool>)).
- Layout of the 0x80-byte value: String at +0 and +0x18, L1Map at +0x30, u64 at +0x50, 12 bytes at +0x58, a 20-byte
  key at +0x64, a bool at +0x78.

Inferences
----------

- Field order. search_orders.py builds all 840 declaration orders of the seven fields that keep the two strings and
  the map in sequence. 24 produce a 499-byte clone and exactly one equals the node: n, o, r, m, a, x, b
  (offline.log). A first try with C7 of RE-010-i3919-exchange-l1map-row-clones (n, o, m, x, r, a, b) gave 514 B.
- Types are layout stand-ins: r is modelled as [u32; 3] and a as A([u8; 20]); a 12-byte or 20-byte field of another
  Copy type with the same alignment gives the same code. The names are ours.
- The registered BTreeMap drop called on unwind by 0x5235990 (0x51b3990) carries an alt_state_decode
  BTreeMap<User, Proposal> label in the registry. That suggests, but does not prove, that C7 is a proposal value type.
  The crate that defines the struct is unknown, so the window is tagged dependency rust-core under foundation, like
  the derived row clones of RE-010-i3919-exchange-l1map-row-clones, and is not credited as first-party code.

Unknowns
--------

- The real type name and crate of C7, and what the 12-byte and 20-byte fields hold.

Reproduction
------------

    python3 -B research/work-items/RE-010-node115-c7-subtree-clone/rebuild.py --build BUILD_DIR
    python3 -B research/work-items/RE-010-node115-c7-subtree-clone/rebuild.py
    python3 -B research/work-items/RE-010-node115-c7-subtree-clone/search_orders.py BUILD_DIR
    python3 -B -m unittest tests.test_node115_c7_subtree_clone

rebuild.py is the RE-010-i3919-exchange-l1map-row-clones script unchanged (it runs cargo with -Csave-temps
offline and compares the objects through RE-001-node115-alt-l1map-rows). The probes are compiled, never run.
This packet closes no gate.
