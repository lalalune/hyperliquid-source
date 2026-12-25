RE-002-node115-part-vendored-crates-14-reserve-json
===================================================

Three node #115 functions on the vendored-crates part 14 list (issue #11389): the serde_json
PrettyFormatter `Serialize` impl of the exchange type `Reserve`, in three copies (0x2bbdf50, 0x369dc80,
0x5a09eb0, 1094 bytes each). They come from the trading-state encoder library of
RE-002-node115-trading-state-encoders, built with four edits (plan.json `edit`):

1. and 2. The two edits of RE-002-node115-part-vendored-crates-14-encoder-types (`OpenOrderTracker.user_to_data`
   keeps its name; `SeqMap::serialize` passes the map by reference).
3. `Reserve.yearly_rate_curve` (`y`) has no `skip_serializing_if`. In #115 the writer emits the key `y`
   (0x2bbe218, length 1) straight after the `l` value (call at 0x2bbe205) with no test of the curve fields.
   The library compared the four curve words at +0x80..+0x98 with zero first.
4. `Reserve.ltv` (`v`) has no `skip_serializing_if`. In #115 the `v` field writer (0x2ce4e50) is called
   unconditionally after the `o` writer (0x2ce4bb0) at 0x2bbe29b. The library tested the Option tag first.

Observations (offline.log)
- Control, `--plain` (edits 1 and 2 only): none of the 12 searched targets matches.
- `python3 packet.py --rebuild DIR --write` and `--rebuild DIR`: 3 of 12 targets match, and the rebuilt
  bodies equal the stored ones.
- `python3 packet.py`: 3 functions, 3282 bytes, 2923 raw-equal, from 1 compiled body. Every byte outside the
  relocation fields is equal. 4 of 4 negative controls are rejected.
- Callee sizes: 41 equal, 13 different; each window with a differing callee size says so in its label.

Not matched (searched, listed as missing in offline.log)
- The rmp-serde writers of `Reserve` (0x2bbdba0, 934 bytes, and 0x2bbe3a0, 1473 bytes, each with two copies)
  differ in one instruction: #115 loads the `o` value (`mov rdx, [r15+0x10]` at 0x2bbde8e) and its field
  writer 0x2ce6710 (145 bytes) inlines the `UsdcPx` newtype chain down to `rmp::encode::write_uint`
  (0x25e9c70). This build passes a pointer to a 107-byte field writer that tail-calls an out-of-line
  `serialize_newtype_struct` with the 10-byte name `UsdcPxPriv`. The cause is not established.
- `RetraceLimit` (0x2d37650), six `collect_seq` / `serialize_entry` generics (0x2ead7e0, 0x2eafcb0,
  0x2eb8dd0, 0x2eaefc0, 0x2ebe9d0, 0x2ebed90): close in mnemonics, not equal in bytes.

The component is exchange, from RE-002-node115-trading-state-encoders/components.json.

Method and limits
- Edits 3 and 4 are established for `Reserve` only, from the #115 code above.
- Relocation fields are recorded from #115, not linked.

Rebuild after upstream harness change (2026-12-23)
- 891efa0788 changed the shared encoder harness (SeqMap through indexmap serde_seq; two LevelSummary roots removed), so
  the plan edit for SeqMap no longer applied. plan.json now carries two edits that restore the earlier harness text.
  The rebuild with them gives the stored bodies again (last entry of offline.log).
