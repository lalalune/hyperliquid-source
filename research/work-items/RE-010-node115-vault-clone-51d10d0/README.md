RE-010 node 115: the out-of-line value clone of BTreeMap<[u8; 20], Vault> (0x51d10d0)
=========================================================================================

Node 115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3915.

Result
------

One new window. The derived Clone at 0x51d10d0 (818 B, complete .eh_frame FDE) equals the Rust 1.95.0 ThinLTO
function `<Vault as Clone>::clone` built here, outside its 18 relocation fields. The exception table and the
referenced panic location (alloc/src/collections/btree/map.rs:306:46) are equal and every operand resolves
consistently (records.json). This is relocation-qualified, not a linked identity.

Observations
------------

- Callers: only BTreeMap<K, V>::clone::clone_subtree 0x5232e10 (calls at 0x5232f17 and 0x5233137; offline.log),
  which RE-001-node115-alloc-l1map-set-clone-subtree registers with "V = 184 bytes cloned and dropped out of line".
  It is not registered again here.
- The clone calls the L1Map halves out of line (BTreeMap clone_subtree 0x522bc40, VecDeque clone 0x582f200), the
  BTreeSet clone 0x521b4d0 for the third relationship variant, and drops the map with 0x51c82a0 on unwind; all four are
  registered by other packets.
- Layout of the 0xb8-byte value: an enum with a u64 tag at +0 (tag 2 holds a BTreeSet of 20-byte keys), Strings at
  +0x20 and +0x38, the L1Map at +0x50, 16 bytes at +0x70, 12 bytes at +0x80, 20-byte keys at +0x8c and +0xa0,
  one-byte fields at +0xb4..+0xb7.

Inferences
----------

- Type. The vault tracker type of RE-001-node115-p08-book-drop (harness/l/src/trackers.rs, `Vault`) has exactly this
  layout: name, description, create_time (chrono-like 12-byte time), vault_user, leader, user_states (L1Map),
  leader_commission (f64), is_closed, lockup_duration (f64), allow_deposits, relationship (Normal, Child,
  Parent { child_addresses }), always_close_on_withdraw, s (status). Declaring the fields in that order gives the
  node bytes. Before this, the stand-in field-order search of earlier runs reached 798 B at best. The drops
  0x4c30c00 and 0x51c1320 already carry `drop_in_place::<alt_state_decode::trackers::Vault>` labels.
- The map value type (VaultUserState) is modelled as [u64; 6] (48 bytes): the map halves are calls, so only its
  size matters here. The address type is the stand-in A([u8; 20]).
- Like the derived value clones of RE-010-node115-c7-subtree-clone, the window is tagged dependency rust-core
  under foundation and not credited as first-party code.

Unknowns
--------

- The real VaultUserState and address types; which crate holds the Vault definition in node 115.

Reproduction
------------

    python3 -B research/work-items/RE-010-node115-vault-clone-51d10d0/rebuild.py --build BUILD_DIR
    python3 -B research/work-items/RE-010-node115-vault-clone-51d10d0/rebuild.py
    python3 -B research/work-items/RE-010-node115-vault-clone-51d10d0/callers.py 0x51d10d0
    python3 -B -m unittest tests.test_node115_vault_clone_51d10d0

rebuild.py is the RE-010-node115-c7-subtree-clone script unchanged (cargo with -Csave-temps offline, compared
through RE-001-node115-alt-l1map-rows). callers.py scans .text for direct calls. The probes are compiled, never run.
This packet closes no gate.
