# RE-008 · #3926 · Peer supervisor poll (0x5a7e540)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what source compiles to the async block at `node/src/consensus/server.rs:318`, which starts the
  [outbound workers](../RE-008-node115-c3926-outbound-worker/README.md)?
- Claim status: observation for bytes, destinations, data and unwind records; inference for names and source shape.
  No gate is requested.

## Findings

The #115 FDE 0x5a7e540..0x5a7f395 (3,669 bytes) is equal outside its 73 relocation fields, and equal in full after
S + A - P. The unwind record and exception table are equal too.

Every pass of the loop:

1. copies the peers' addresses under the lock scope `unprocessed_validator_to_ip` (line 322), and the validators'
   addresses under `connecting_new_ip_copy_node_ips` (324);
2. for each validator and address: notes that its own key was seen and skips it; removes the entry from the first copy and
   skips it when the address is unchanged; otherwise makes a channel for 10,000 messages, stores the sending half under
   `insert` (340) and spawns a worker (network.rs:191) to port 4003;
3. reads the clock, and gives each peer that was not among the validators an expiry time, 30.0 s ahead, unless it has one;
4. moves the peers whose time has passed into a set, and removes them under `remove_inactive_validators` (367);
5. panics with "Home validator has left the active set. May not have enough stake to be in active set." (376) if its own key
   was not seen, and otherwise sleeps 5.0 s.

The match also fixes source shape:

- **The map's owning iterator is a struct around a private two-form enum.** With a plain enum, its fields are carried around
  the outer loop. This holds for the iterator of `L1Map<Address, Ipv4Addr>`, whose drop glue is 0x5a3f700.
- **The expiry loop stands in the async block itself.** The key's stack slot at `rsp+0x160` is shared with nothing. rustc
  gives that variable no storage markers, and inlining a helper would have added them.
- **The "own key seen" flag is declared before the validators' addresses are copied.** The other order duplicates the check of
  the first copy's drop flag in three landing pads.
- **The queue is stored before the worker starts.**
- **The worker's first unread 20-byte argument is this node's own key, the second the peer's key.** Its name is
  "forward msgs from src=... to dest=...", followed by a space and the socket address. This settles the roles that the worker's packet left
  as an inference; the flag tells whether the peer is in the B-tree captured at +0x40, whose meaning stays unknown.

## Limits

- Only this function is credited. Callees are bound by address and not compared here; `or_insert_with` at 0x4da74b0 has no
  matched window yet.
- What gets inlined depends on how the compiler splits a crate into codegen units. In #115 `drop_in_place<Chan>` stays a call,
  `chan::channel` is compiled apart from `bounded::channel`, and the function that starts the worker is inlined at link time.
  The part of [node/lib.rs](source/node/lib.rs) below the scaffolding comment, the filler in `server` and 3 units for `node`
  reproduce that. They are not evidence about how #115 was split.
- `bl` holds stand-ins. Its lock scopes, `now` and `retain` do not have their #115 bodies, and only their calls are matched.
  The expiry interval is applied in the callee 0x4da74b0, which loads 30.0 s from 0x458cd8. This packet does not match that callee.
- Source locations and format strings are checked in #115; the model's own lines differ. Names and log texts are inferred.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution. Takes a few minutes.

```bash
P=research/work-items/RE-008-node115-c3926-peer-supervisor
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte, changed operands and
constants, and five source edits that must not match. [Comparison](records.json), [unlinked body](rebuilt.hex).
