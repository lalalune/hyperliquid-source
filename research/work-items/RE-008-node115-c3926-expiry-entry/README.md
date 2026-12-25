# RE-008 · #3926 · Peer expiry entry (0x4da74b0)

- Component: foundation, for the consensus slot (its generic code is `base/src/l1_map/entry.rs`). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what does the [peer supervisor](../RE-008-node115-c3926-peer-supervisor/README.md) store for a peer that is not among
  the validators? Its packet left this callee open.
- Claim status: observation for bytes, destinations, data and unwind records; inference for names and source shape.
  No gate is requested.

## Findings

The #115 FDE 0x4da74b0..0x4da774f (671 bytes) is `Entry::or_insert_with` of an `L1Map` from a 20-byte address to a 12-byte
`NaiveDateTime`. It is equal outside its 16 relocation fields, and equal in full after S + A - P. The CIE and FDE are equal;
neither side has an exception table.

- An occupied entry is returned unchanged, so a peer keeps its first expiry time.
- A vacant one gets the caller's clock plus 30.0 s (0x458cd8). The seconds go through `duration_from_seconds`, and the nanoseconds
  are clamped to `i64::MAX`. A sum out of range becomes chrono's last time, 262142-12-31T23:59:59.999999999 (0x4679d0).
- The cached arguments are checked before the clock is read from the closure: a log call whose text is gone.

The match also fixes source shape:

- **The clock is copied into a helper, which hands it on by reference.** Passing the reference straight through gives 660 bytes.
- **The helper overwrites its copy and returns that.** Returning the sum directly has the same size but swaps the two loads that
  copy it: the block then has no storage marker ahead of the copy.
- **The duration is computed inside the argument of `checked_add_signed`.** Bound to a name first, it gives 694 bytes.

## Limits

- Only this function is credited. Callees are bound by address and not compared here.
- `L1Map::entry` is a stand-in without the change of form that #115 makes there. `inline(never)`, `seed` and `keep` are scaffolding:
  #115 has more callers of these functions than the model.
- The supervisor's packet still has its own stand-in for this closure. Both functions do not yet match in one build, because the
  shared helper changes how that crate is split into codegen units.
- Names and the log text are inferred.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution. Takes about two minutes.

```bash
P=research/work-items/RE-008-node115-c3926-expiry-entry
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte, changed operands and
constants, and four source edits that must not match. [Comparison](records.json), [unlinked body](rebuilt.hex).
