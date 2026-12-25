RE-010 #3924: book user-state conversion From impl (0x58c2440, 0x58c25f0)
=========================================================================

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: two complete .eh_frame FDEs match a rustc 1.95.0 rebuild in every byte outside their relocation fields:
  0x58c2440..0x58c25ef and 0x58c25f0..0x58c279f (431 B each, 400 raw-equal each, 9 relocations each; see offline.log).
  Both are the serde(from = ...) conversion of a book user state, registered with component orderbook (first-party
  book state code; the type names come from the alt_state_decode::book labels already in the registry).
- Static ELF reads and an offline build only; the node was not executed.

Observations
------------

- Input (0x78 B, by pointer): a ring of 8-byte keys at +0x00 (cap, ptr, head, len), an L1Map of Oid to a 200-byte trigger
  order at +0x20 (0xd0-byte ring rows; tree form when cap is i64::MIN), an optional L1Map at +0x40 (None is i64::MIN + 1),
  and a BTreeMap of plain values at +0x60. Output (0x58 B): the ring, the chosen L1Map, the BTreeMap.
- When +0x40 is Some it is moved out and the legacy map is dropped first (tree form: 0x5246090, the registered
  BTreeMap of Oid to TriggerOrder drop; ring form: 0x58599f0 then a 0xd0 * cap sdallocx). When it is None the legacy map
  is turned into its 72-byte L1Map IntoIter (tag 2 = ring) and passed to an L1Map from_iter: 0x4d55220 in 0x58c2440,
  0x4d54d50 in 0x58c25f0. Apart from that call the two node bodies are identical, and so are the two rebuilt instances.
- Unwinding frees the key ring and drops the BTreeMap with 0x5242f10.
- Each function has two call sites (0x58c2440: 0x59182a4, 0x597dd3d; 0x58c25f0: 0x5918444, 0x597029d), none in a
  registered window. The owner table lists both as lead crate:rmp_serde by callers; the code itself is the book
  type's conversion, not rmp_serde code.

Rebuild
-------

harness/ is an MIT cdylib (crate us) with the L1Map stand-in in a second crate (harness/l1), as in
RE-010-i3924-vote-row-clone. The conversion is

    let UserStateSerde { reduce_only_oids, book_order_keys, U, untriggered_orders } = s;
    let u = U.unwrap_or_else(|| untriggered_orders.into_iter().map(|(o, t)| (o, UntriggeredOrder::Trigger(t))).collect());
    BookUserState { r: reduce_only_oids, b: book_order_keys, u }

Build: cargo +1.95.0 rustc --release --offline --locked --lib -- -Csave-temps -Csymbol-mangling-version=v0, thin LTO,
overflow checks, CARGO_INCREMENTAL=0.

What decided the shape (bounded local probes, not part of this packet's log; stated without numbers):

- A plain match on U drops the legacy map after the output stores and is longer; unwrap_or_else drops it inside the
  closure path first, as the node does.
- Destructuring the input first moves the key-ring pointer and the BTreeMap address into registers before the branch,
  which the node's unwind path uses. Destructuring with reduce_only_oids named first, and building the output with r
  first, gives the node's instruction order and store order.
- The legacy map drop stays out of line only with a trigger-order type that owns two buffers (as 0x5246090 frees) and
  with further users of that drop (the dropmap_* harness functions).

Commands
--------

- python3 research/work-items/RE-010-i3924-book-user-state-from/verify.py (replay against the node)
- python3 research/work-items/RE-010-i3924-book-user-state-from/verify.py --build (fresh offline rebuild equals rebuilt.hex)
- python3 tools/run_tests.py --only tests/test_action_dispatch_i3924_book_user_state_from_115.py

offline.log holds the output of verify.py --write.

Unknowns
--------

- Which node copy is the perp and which the spot instance is not established; the harness pairs PerpMarket with
  0x58c2440 by address order only. Payload types are layout stand-ins; field names follow the existing book model
  (RE-008-node115-vendored-p02-decoders), whose own From impl differs from this one.
- The from_iter callees 0x4d55220 and 0x4d54d50 are registered as differing-callee copies (node115-dcopy-*) of a staking
  layout representative; their element types are not established by this packet.
