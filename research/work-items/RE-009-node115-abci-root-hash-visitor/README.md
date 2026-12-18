# RE-009 #3923 · State-root visitor for a cached 32-byte hash (0x43087c0)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Toolchain rustc 1.95.0, opt-level 3, thin LTO, 16 codegen units, jemalloc
(the harness of [RE-009-node115-abci-low-root-writers](../RE-009-node115-abci-low-root-writers/README.md) plus one function).
Partial: one newly registered window, 202 B. No gate change.

## Observations (from `offline.log`)

- 0x43087c0..0x430888a is one complete `.eh_frame` FDE. It has no direct
  callers; one relative relocation at 0x6479918 points at it (a visitor
  table entry, as for the other state-root leaf visitors).
- The body is the `fixed::<32>` leaf visitor of the low-root-writers packet
  (0x141b530, 198 B) plus one call: it first calls 0x3ef3bd0 and copies the
  32 bytes that call returns. It then checks the leaf niche, appends the 32
  bytes to the buffered writer (fast path or `write_all_cold`), logs
  `hash error: {e}` on failure and returns status 4.
- The rebuilt `hashed` function (writers.rs) is 202 B. All 166 bytes outside
  the 9 relocation fields are equal; 167 bytes are raw-equal. Every
  relocation field is bound: GOT slots for `write_all_cold`, `io::Error`
  Display, `_eprint` and `panic_in_cleanup`, the `hash error` format
  literal 0x44a79d, `drop_in_place<io::Error>` 0x141ab00, `_Unwind_Resume`
  and the getter 0x3ef3bd0. 21 mutated controls are rejected.
- Two clean builds give the same binary hash.

## Inferences

- 0x3ef3bd0 dispatches on the receiver first word through a jump table and
  returns a pointer into the receiver, initialising a per-variant `OnceLock`
  on first use: a cached-hash getter of an enum. This packet does not rebuild
  it. In the harness it is a never-inlined stand-in (`Hashed::hash`), bound
  to 0x3ef3bd0 only as the call destination.

## Unknowns

- The enum that owns the cached hash, and the body of 0x3ef3bd0 (unregistered).

## Reproduce

```
python3 research/work-items/RE-009-node115-abci-root-hash-visitor/verify.py
python3 tools/run_tests.py --only tests/test_abci_root_hash_visitor_115.py
```
