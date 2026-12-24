# RE-015 node 115: drop_in_place of the /info reply, 0x2ddfa00 (partial, issue #11390)

- Component: `info-api` (first-party). Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim: one complete FDE, `0x2ddfa00..0x2ddfa98` (152 B), equal outside its 7 relocation fields to rustc 1.95.0 output;
  every relocation resolves to the node address of the same callee. No gate is requested.
- Found from part list rust-core-p05 (allocated by address); the owner is info-api, not rust-core.

## Observations (from #115 bytes)

- The /info request handler body `0x2e3ed10` (RE-015 batch 10) calls `0x2ddfa00` twice; batch 10 names the destination
  "drop reply" and maps it to `drop_in_place<mylib::Reply>` of its harness.
- `0x2ddfa00` reads the u64 at +0: 3 drops a HeaderMap at +8 (`0x2df93d0`) and calls the Bytes vtable drop for the
  Bytes at +0x68; 4 returns; any other value drops a serde_json Value at +0x60 (`0x2df7c40`) and a HeaderMap at +0.
  The tag is a plain compare (`cmp rax,3` / `cmp eax,4`), not a relative discriminant with `cmov`.

## Source and result

`harness/` is the batch-10 harness (vendored crates reused from that packet by path) with one change in
`mylib/src/lib.rs`:

```rust
pub enum Body2 { Json { value: Value, headers: HeaderMap }, Raw(Raw) }
pub enum Reply { Body(Body2), Error }
```

and the three uses adjusted (`Reply::Body(Body2::Raw(..))`, `Reply::Body(Body2::Json { .. })`).

- With it, `drop_in_place<mylib::Reply>` is 152 B and equal outside relocations (128 raw-equal bytes); the 7 fields
  resolve to HeaderMap drop `0x2df93d0` (3), Value drop `0x2df7c40` (1), `panic_in_cleanup` GOT `0x64df4c0` (2) and
  `_Unwind_Resume` `0x63f0a50` (1). `check.py rebuild` reproduces the body, relocations and symbols.
- Negative results in `offline.log`: batch 10's three-variant `Reply { Json, Raw, Error }` gives a 162-byte drop
  (relative discriminant with `cmov`), and with the nested form the batch-10 handler body rebuilds as 10,229 B instead
  of 10,179 B (an extra copy of the reply before `respond`). So the real source of the reply type is **not reconciled**
  with the handler. Scratch probes not in the log: the order `Raw, Error, Json` gave 165 B; `Option<Body2>` gave the same
  152-byte drop and the same 10,229-byte handler.

## Inference and unknowns

- Inference: the node's reply type is a two-level enum (an outer two-way enum or Option around a two-variant body). The
  names `Reply`, `Body2`, `Body` and `Error` are stand-ins; the outer form and how the handler builds it are unknown.
- The handler window stays registered from batch 10 unchanged.

## Files

`check.py` (record / rebuild / baseline / verify / self-test), `records.json`, `bodies.bin`, `offline.log`, `harness/`, `MANIFEST.sha256`.
Rebuild: `python3 research/work-items/RE-015-node115-info-api-reply-drop/check.py rebuild $TMPDIR/t` (about 1 minute).
