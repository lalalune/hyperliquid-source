# RE-001 node #115: Result<SmallMap> drop with 33-byte rows (#3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

One complete `.eh_frame` function of #115, 0x2de1da0 (294 bytes, 271 raw-equal), equals the post-ThinLTO
`drop_in_place::<Result<SmallMap<Bytes<32>, bool>, serde_json::Error>>` of this build outside its relocation
fields. It was unregistered at census time. Its only caller is the SmallMap JSON reader 0x2d76070 (four call sites,
0x2d766fd to 0x2d7672a), registered by `RE-001-node115-foundation-small-map-json-wave3`. No other #115 function of the
same length equals the body outside relocations (scratch scan, offline.log).

## Method

* The harness is a copy of `RE-001-node115-foundation-small-map-json-wave3` (Cargo.toml, Cargo.lock, pairs,
  small_map, src) with one line added to the `drop_only` model list in `src/bin/drop_only.rs`: `Bytes<32>, bool;`.
  `build.sh` builds only the `drop_only` binary with feature `drop_by_reference` (16 codegen units, thin LTO).
* Observation: the #115 body tests the first word for the niche `i64::MIN` (tree arm: an inlined `IntoIter` loop over
  `dying_next` 0x2440e60 with no per-entry drop), for `i64::MIN + 1` (the error arm: a boxed 0x28-byte
  `serde_json` `ErrorImpl` whose code 1 drops an `io::Error` through 0x2df7230 and code 0 frees a `Box<str>`), and
  otherwise frees a ring buffer of `cap * 33` bytes with alignment 1.
* Observation: `dying_next` 0x2440e60 reads `parent_idx`/`len` at 0x168/0x16a and the edges at 0x178, which is the
  B-tree node of a 32-byte key and a 1-byte value. `[u8; 32]` keys with `bool` values fit both strides; the real
  key and value types are not named in the binary (Bytes<32> and bool are layout stand-ins).
* Callees: the PC-relative call to `dying_next` reaches 0x2440e60, already registered by
  `RE-002-node115-wave20-mono-link`. Our `dying_next` for this model is 958 bytes against 938, so it is not equal and
  is recorded in census.json under `callees_differing_at_registered_destinations`. The verifier of this packet accepts a
  differing callee only when its #115 destination is a registered window. The `io::Error` drop, `_Unwind_Resume` and
  `_rjem_sdallocx` are external to the harness objects and not compared.

## Check

`bash build.sh OUT` then `python3 verify.py OUT/reference/objects` rebuilds and requires the same census;
`python3 verify.py` alone rechecks the committed body against #115 (digest, relocation-qualified compare, one
corrupted control). Output: offline.log.
