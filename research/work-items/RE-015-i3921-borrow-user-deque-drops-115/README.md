# #3921 / Slice B: borrow/lend user query cleanup

Agent `bx_f8vypmgd_agent-4`; target Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9b586d10f9`. All coordinates below are ELF virtual addresses.

## Observations

The `borrowLendUserState` timed closure at `0x2a47db0` has four exception cleanup
calls into three previously unregistered complete FDEs: `0x29e7910..0x29e7938`,
`0x29ef680..0x29ef6a8`, and `0x29e2f90..0x29e2fb8`. The existing query map
provides the arm association. The verifier rechecks the closure hash, call
instructions, targets, FDEs and four LSDA landing pads.

All three load the word at +16. Signed minimum transfers to `0x2470760` with
pointer +24. Otherwise zero skips freeing; a positive capacity frees the buffer
at +24 with size `capacity * 56`. The allocator slot is `0x64df4a0`.
There are no literal, jump-table or vtable references in these three bodies.

## Independently authored model and limits

`model.rs` reconstructs only this ownership shape: a 16-byte plain prefix and
an enum containing either a BTreeMap or VecDeque of 56-byte pairs. A Vec model
instead produced an explicit-tag 43-byte destructor. With VecDeque and one CGU,
the model produced 43 bytes with a different branch ordering; 16 CGUs reproduces
all 40 bytes outside the two actual compiler relocation fields. Changing pair
stride to 64 preserves the wrapper extent but fails the comparison.

Names, key/value types and prefix meaning are inferred. The target does not
establish that keys are u64 or that values are six u64s. Non-owning stand-ins
model the observed stride and tree leaf layout; query computations are outside
this packet. Do not treat this as recovery of their schema.

Each wrapper's PLT32 field at +17 maps the same compiled BTreeMap destructor to
`0x2470760`; GOTPCREL at +35 maps `_rjem_sdallocx` to `0x64df4a0`. The mapping is
one-to-one within this packet. No target operand is written into compiler code.
The source blob is the unlinked section, reused by three complete comparisons.

The 849-byte tree helper is **excluded from credit**. Its compiled and target
bodies differ at 14 non-relocation bytes (two instruction-order changes). Its
six relocations and panic references are not qualified here. The original source
and raw comparison are retained in `records.json`; the helper remains a closure
gap. No helper or out-of-slice implementation window is registered. Likewise the
104-byte pair reserve-state cleanup at `0x29eb2c0` reaches another tree helper
and is not part of this match. The whole component denominator and identity
remain open. No progress gate changes.

## Evidence

- Change types: non-ui.
- Test results: rustc 1.95.0, Linux x86-64, edition 2024, opt-level 3, overflow
  checks, ThinLTO, 16 CGUs. The existing locked batch-10 workspace supplies the
  vendored jemallocator. `verify.py --rebuild` compiles the committed Rust and
  two controls in fresh temporary directories and requires identical records.
- Proof of change: three complete 40-byte cleanup bodies, 120 bytes total,
  zero non-relocation differences. `records.json` preserves every raw difference,
  relocation, destination, negative source build, and the unqualified helper.
- Runtime logs: `offline.log`; static inspection and compilation only. Neither
  the captured node nor the compiled probe is executed.

```sh
python3 research/work-items/RE-015-i3921-borrow-user-deque-drops-115/verify.py --rebuild --self-test
python3 -m pytest -q tests/test_info_api_borrow_user_deque_drops_115.py
```

Next: recover the concrete pair types from the producer, and close the tree
helper's instruction ordering and referenced panic metadata before claiming
callee equivalence.

Validation scope: the new pytest and the query-map tests pass through the
isolated runner. The adjacent `test_info_api_query_reply_drops_115.py` has a
pre-existing failure in `test_registered_source`: it expects `0x29e7c40` in
`fp-info-api.json`, where the starting commit also has no such entry. The full
3,444-file `make test` run was stopped; no full-suite pass is claimed.
