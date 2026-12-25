# L1Map serde visitors in node #115

`L1Map<K, V>` is the sorted map of the state machine (`base/src/l1_map`): a ring of up to 64 rows and a B-tree above
that. This packet rebuilds its `Deserialize` visitor, `visit_map` and `visit_seq`, from Rust source and compares the
compiled functions with complete functions of hl-node #115 (SHA-256 `a6e2897c...b5301`).

| Result | Count |
|---|---|
| Complete functions equal outside relocation fields | 223 (179,031 bytes) |
| Bytes also equal without masking | 166,324 |
| Distinct compiled bodies | 123 |
| Functions where several K, V pairs compile to the same code | 46 |
| Callees whose own compiled body was compared / is equal | 1,345 / 1,027 |

Each function has the length of a complete `.eh_frame` function, the same bytes outside its relocation fields, and
operands that name the right kind of object: constants, strings and jump tables are compared by content, calls must land
on function starts. `census.py --verify` replays the byte comparison from the
saved bodies and checks that one flipped byte per function is rejected; the operand check needs `--rebuild`.

## What is and is not shown

- The generic source is `harness/m/src`. It has to be a separate crate, with the map and the reader in separate modules:
  the target was compiled with the constructor out of line.
- The record types come from earlier decoder packets (`RE-008-alt-*`). Key newtypes in `harness/l/src/mine.rs` were named
  from the strings the target passes to serde.
- Types with equal layout and equal readers give equal code. `same_code_types` in `census.json` lists the other compiled
  pairs that fit a function; the recorded pair is then a representative, not an identification.
- `callee_bodies` says how many called functions were also compiled here and how many of those are equal to the function
  the target calls. A callee that is not equal means that the value reader is not finished. It is not credited here, and the
  value type named in the symbol is then provisional.
- `OrderCore.sz` is `Option<Sz>` as in `RE-008-fam-a-order-decoders`, whose `TriggerOrder` reader is equal to the one
  these map readers call.
- The `Hint` value enum has the variants of `KeywordHint`; the target reads it under the serde name `Hint`.
- `Hip3SubDeployerActionVariant` in the harness has placeholder variant names.
- Maps keyed by the uninhabited `NoVoter` never decode a value, so only the value's size and alignment reach the code.
  `Unobserved12` (`[u32; 3]`) is a layout stand-in for the 12-byte value, not an identification of the value type.
  Rows readers of a zero-sized row need serde's `cautious` rule (no preallocation for zero-sized elements), now in
  `harness/m/src/read.rs`; `RE-001-node115-foundation-json-no-voter`, which builds this crate, replays unchanged.
- The node holds the state decoders twice. In the second copy (about `0x596…–0x59c…`) a zero length hint stores the
  register that holds the capacity instead of the constant 0, as `RE-005-i3912-l1map-rmp-visitors` found: the row vector
  is allocated by a function of another module, which LLVM inlines only after the ThinLTO import. `harness/m2`
  (crate `state_map_b`) is `harness/m` with that allocation moved to `prealloc.rs`, and `harness/l2` (crate
  `alt_state_decode_b`) reads the same records' maps through it. Windows whose symbol comes from that crate are those
  second-copy readers; the label names the key and value types only. The function name and module of the allocator are
  mine.
- `harness/l3` (crate `alt_state_decode_c`) reads `L1Map<Round, CValidatorStakes>` through `state_map_b` in a crate of its
  own. The target value reader at 0x48b0650 references `validator_to_stake`, `hv`, `max_n_validators` and
  "struct CValidatorStakes with 3 elements"; the row stride is 80 bytes (size-hint clamp 0x3333). In #115 the error path
  of these visitors drops the rows in an inlined loop through a 216-byte row destructor (0x5b0bda0) whose calls (0x51dc470 `dying_next`, 0x5242510) indicate an inlined
  `hv` set drop. Without the next device the vector drop of our build stayed out of line (not
  logged here). What gave #115's code was a second, never-inlined consumer of
  `BTreeSet<CValidator>` (`validators_of`, an `into_iter().collect()`), the device the shared BTreeMap-drop finding
  describes. That function is a build device, not a claim about the node. It gave three windows: 0x598e2f0
  (visit_map), 0x59cbfa0 (SeqAccess visit_seq) and 0x599bec0 (byte SeqDeserializer visit_seq).
- `harness/l4` (crate `alt_state_decode_d`) reads `L1Map<User, exch::ReferrerState>` and `L1Map<Address, trackers::Vault>`
  through `state_map_b` in a crate of its own. The key and value types are those of the #115 tuple readers the
  SeqAccess visitors call (their registered symbols are `TupleVisitor<User, exch::ReferrerState>` and
  `TupleVisitor<Address, trackers::Vault>`); the part list had named other types for these extents. It gave four
  windows: 0x596eb00 and 0x5990870 (visit_map), 0x59998d0 and 0x59ccf10 (SeqAccess visit_seq).
- Three extents that main held only as automatic copy entries (`node115-dcopy-27c5680`, `node115-xcopy-2814490`,
  `node115-xcopy-59c69e0`) are registered here from compiled source instead.
- The final link ignores unresolved jemalloc symbols. The linked program is not used, only the post-ThinLTO objects.

## Reproduce

```sh
cd harness
RUSTFLAGS='-C link-arg=-Wl,--unresolved-symbols=ignore-all -C save-temps -C symbol-mangling-version=v0' \
  CARGO_TARGET_DIR=OUT cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu
cd .. && python3 census.py --verify --rebuild OUT/x86_64-unknown-linux-gnu/release/deps
```
