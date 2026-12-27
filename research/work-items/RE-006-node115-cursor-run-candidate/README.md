# RE-006 node 115 · order cursor run 0x22e81c0 (partial, unmatched same-extent candidate)

> Superseded: `RE-010-node115-exchange-cursor-run-22e81c0` matches this function. The registered row now points there; this packet stays as the record of
> the earlier candidate.

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`. Result:
**partial**. One compiled body has the full FDE extent (450 bytes) and differs in 58 bytes outside relocation
fields; 372 bytes are raw-equal. It is registered as a comparison (label "unmatched same-extent candidate"), not
as a match.

## Observations (from the bytes, see offline.log and records.json)

* 0x22e81c0 is a 450-byte FDE with one caller (0x2c2e230). It looks an order up through a GOT-called function
  (0x64e4e90; the result is used as a reference), builds an empty `Vec` of 0x2c8-byte events, copies the
  0x58-byte action argument into a closure together with that reference, several state pointers, the u64 at
  state +0x39d0 and a copy of the 20-byte user, and passes the closure to a generic helper 0x2d36860
  (3,564 B) with state +0x3ce8. It then calls 0x241a3c0 (3,287 B) with the events and the state and returns the
  helper result. Cleanup pads drop the result (0x2308120), the events (0x23022d0) and the action (0x22feeb0).
* The differences are in two places (offline.log, `--listing`): (1) the closure copy of the action: the node
  stores the first 16 bytes (xmm0 to rsp+0x20) last, the build stores them first; (2) the cleanup tail: the node
  places the `panic_in_cleanup` GOT call after the events-drop pad and its `_Unwind_Resume`, the build places it
  right after the result-drop pad. That moves three call fields (offsets 406, 419 and 427 of the build), so
  records.json lists them under `displaced_relocations` and they are NOT masked: their bytes count among the 58
  differing bytes. Two jump displacements change with the move.

## Ownership

The owner table (RE-001 owners.tsv) gives `lead component:exchange` (inventory rule). No caller or callee is
registered yet. The window follows the owner table; the event type and the helper at state +0x3ce8 suggest book
work, so the owner may move when the callees are identified.

## Source and method

[harness/src/main.rs](harness/src/main.rs) has `cursor::run` with stand-in action (`A`, 0x58 bytes with a
two-variant `Kind` of two `Option<String>`), event (0x2c8 bytes) and state types placed at the offsets the
bytes show; [harness/src/lib.rs](harness/src/lib.rs) has the lookup, user key and error types. Callees are
`inline(never)` placeholders. The harness is built with cargo (rustc 1.95.0, ThinLTO, 32 codegen units,
jemalloc, vendored crates from `src/`, lockfile without registry packages). [verify.py](verify.py) rebuilds
it, compares the body with the FDE, resolves every relocation that sits at the same offset in the target and
records the exact differing offsets; verification fails if they change.

## Unknowns

* The real names and types.
* What gives the node copy order and cleanup placement. In scratch builds (not logged here) codegen units 1
  to 256, a named closure, the helper in the lib crate, the event Vec created before the lookup, a reborrow of the
  state and other event layouts did not change them.

## Replay

```sh
python3 research/work-items/RE-006-node115-cursor-run-candidate/verify.py --rebuild --self-test --listing
```

`--generate` rewrites bodies.bin and records.json from a fresh build. `--listing` needs capstone.
