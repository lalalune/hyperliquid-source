RE-007-node115-dex-registry-vote-event
======================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: one complete FDE, newly registered, is reproduced relocation-qualified by a first-party function compiled
with rustc 1.95.0 (cargo release, opt-level 3, overflow checks, 16 CGUs, ThinLTO, tikv-jemallocator 0.6.0 as
global allocator):

| FDE | bytes | raw-equal / relocation B |
| --- | --- | --- |
| 0x2c02dd0..0x2c03083 | 691 | 616 / 76 |

Every non-relocation byte is equal (rebuild.py, offline.log).

Not registered: 0x54f2b10..0x54f2dc3 (691 B) is a second copy. The same build is relocation-qualified against it
(627 B raw-equal, offline.log, --unregistered-copy) and its call list is the same except for the event drop glue
(0x5631820 instead of 0x2c97170; both 363 B, 327 raw-equal bytes). It stays out until that copy is tied to
0x2c97170. No other of the 29 FDEs of 691 B has more than 500 equal bytes with 0x2c02dd0 (twin_scan.py).

Observations (target disassembly, offline.log)
----------------------------------------------
- Arguments: sret (Result<(), E>, 0x70 B, Ok tag 0x1a2), state (rsi), a pass-through reference (rdx), request (rcx).
- Request +0x28 >= 0xccccccccccccccc (922337203685477580) returns Err 0x154 with the value at +8.
- GOT call 0x44d7b10 (registered by the bridge lane as finalized-withdrawal vote step) with state +0xba0, the
  request, the pass-through reference, state +0x3f08 and a pointer to a fresh copy of the 12 bytes at state +0x60.
  Its result has the u16 tag at +0, a byte at +2 compared with 1 (cmp al, 1) and 32 bytes at +3: an error is
  copied out, a byte other than 1 returns Ok.
- Clearinghouse Vec at state +0x7c0: empty panics with error 0x156 (unwrap_failed); otherwise the 0x156 temporary
  is dropped through 0x44e0810 and the u64 at clearinghouse +0x4c0 is converted unsigned to f64 and divided by
  1e6 (constant at 0x4599a0). Request +0x28 (signed conversion) / 1e6 and request +0x20 are taken before that drop.
- A 0xb0-byte event is built in one stack slot (tag 0x8000000000000000, then the three values), a 20-byte
  allocation receives request +0x30..+0x44 (vec![user]), the 12 bytes at state +0x60 are copied again, the event
  is copied with memcpy(0xb0) into a second slot, and GOT 0x3fbb2a0 is called with state +0xb9b, the Vec, the
  copy, the 32 bytes and the event copy. 0x3fbb2a0 switches over 24 event variants (dataful variant 0x15).
- Landing pads: drop of the 0x156 temporary (unwrap_failed path), drop of the event (0x2c97170) when the
  allocation error handler unwinds, terminate for a panicking cleanup.

Inferences (rebuild devices; names and types are not proven)
------------------------------------------------------------
- The vote step result is Result<Option<[u8; 32]>, E>: Option tag at +2 gives cmp al, 1 and the hash stays in
  the slot it was split into. A (bool, [u8; 32]) payload gives test al, 1 and an extra copy.
- The state is not Freeze (Cell<u64> in the rebuild), so the +0x60 value passed by value is copied first. With a
  plain state (cfg neg_freeze_state) the body is 647 B.
- The sink consumes (drops) its by-value event. When it only reads it (cfg neg_readonly_sink), rustc deduces the
  parameter read-only, LLVM drops the memcpy and the body is 638 B.
- The event drop glue is not inlined (many variants own heap data). With a lighter event (cfg neg_light_ev) the
  drop folds away and the body is 620 B.
- The amount test is written as !(amount < 922337203685477580); >= gives 690 B (cmp against ...cb). The f64 and
  request +0x20 values are bound before the clearinghouse lookup; building them inside the event literal gives
  690 B. These two were checked in the lab, not in rebuild.py.
- Field names, the event type, the pass-through argument and what the two GOT callees do are unknown; the
  support crate holds stand-ins that only keep signatures and layouts.

Reproduce
---------
    python3 rebuild.py --write --self-test --source-negatives --unregistered-copy   (live rustc 1.95.0 build + controls)
    python3 rebuild.py --verify-only --self-test                                     (committed artifacts only)
    python3 - < twin_scan.py
    python3 -m pytest -q tests/test_dex_registry_vote_event_115.py

Licence: MIT (new code). No node binary was executed.

## Lower caller binding audit for #3920

At base `486bfa4129`, the stored comparison had 19 mask offsets but
did not bind source RELA symbols to the target. The original unwrap was
in main.rs. The independent probe now uses the observed first-clearinghouse
site in [clearinghouses.rs](probe/src/clearinghouses.rs). Remapping
`src` to `l1/src/dex_registry` gives the exact 37-byte path, line 11,
column 29. An indexed slice accessor in exploration produced 690 bytes
and moved the first constant reference from +0xbe to +0xc5. Retaining
the first-element operation restored the original object body hash
`b79d884501800947dc1ac6c088a399c5cf8d25b3ce98f6e2ee00af80b351dede`.
No body, saved comparison, registry interval or gate changed.

The [verifier](verify.py) uses the [limits packet](../RE-007-node115-dex-registry-limits/)
ELF readers. It checks the calls at 0x2bdbd73 and 0x2c08451, two
independent release builds in empty directories, exact function extent,
zeroes at every unlinked field and identical source relocation records.
It checks each node operand against the source symbol role and the
pinned destination, including both references to the decimal divisor,
the two conversion constants, the unwrap text, Location, Debug vtable
size/alignment and its drop and format FDEs. The memcpy import uses
GLOB_DAT at 0x64df508. Both unwind calls use the named PLT jump slot.
All other indirect targets resolve through the GOT to exact FDE starts.
The error and event destructors bind separately at 0x44e0810 and
0x2c97170. Callee bodies and the loaded libc implementation remain open.

The earlier second-copy exclusion above describes this packet only.
RE-010 independently registered the other caller under action-dispatch.
The registry test checks the exclusive lower allocation and rejects
duplicate DEX credit. The verifier never compares the other caller.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, Rust 1.95.0. The appended replay below uses the unchanged release profile, save-temps and the source path remap. Three probe tests cover the amount threshold, absent vote result and missing clearinghouse. The bridge response is synthetic.
- Proof of change: All 19 redirects still pass mask-only comparison and now fail destination validation. The six original controls are retained. Exactly one previously registered 691-byte FDE is covered, with 616 bytes raw equal, all 615 non-RELA bytes equal and no operand placement.
- Runtime logs: [offline.log](offline.log) preserves the earlier exploration and adds the clean replay with source symbols and resolved addresses. No captured program ran. Run from the repository root with the following commands.

```sh
v=research/work-items/RE-007-node115-dex-registry-vote-event
python3 "$v/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$v/probe/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
python3 tools/run_tests.py --only tests/test_dex_registry_vote_event_115.py
```
