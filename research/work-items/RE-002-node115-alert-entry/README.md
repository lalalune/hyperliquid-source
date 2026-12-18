# RE-002-node115-alert-entry: error-alert table entry 0x1554dc0 (issue 11390)

Result: the 807-byte function at `0x1554dc0` (complete `.eh_frame` FDE) is relocation-qualified equal to
std 1.95.0 `HashMap::entry` (hashbrown `rustc_entry`) for `FxHashMap<CodeLocation, V>` where `V` is 56 bytes
(80-byte buckets), built with rustc 1.95.0, ThinLTO, 16 codegen units, rustc-hash 2.1.0 and parking_lot 0.12.3.
Every byte outside two relocation fields is equal: 799 of 807 bytes raw-equal; the 8 remaining bytes are the
two GOT displacements (`bcmp` and `reserve_rehash`), left unfilled in the stored body and not taken from #115.

## Observations (offline.log, census.py)

- `0x1554dc0` has one caller, the direct call at `0x150a208` in `0x1509b70` (4,485 B). That function references
  the node115-base alert strings `ERROR >>> ... @@ [n_logs_swallowed: ...]`, `Alerting if slack configured:` and
  `(not alerting because alerted recently)`.
- It is the twin of the registered `0x1554a90` (occurrence table, 48-byte buckets, packet
  RE-001-node115-foundation-occurrences). The two differ only in the bucket stride: `lea rbx,[rax+rax*4]` and
  displacements -0x40/-0x48/-0x50 instead of `[rax+rax*2]` and -0x20/-0x28/-0x30.
- Its rehash call at `0x1554dc0+0x319` is `call [rip]` through GOT slot `0x64e1138`, which an
  `R_X86_64_RELATIVE` relocation fills with `0x1556cb0` (reserve_rehash). No other code references `0x1556cb0`
  or the slot. census.py checks the caller, the slot target and that one field reaches the `bcmp` import.
- Two independent builds (`build.sh`) give the same body; `census.py --write` extracts it from the post-ThinLTO
  object files and verifies it against the authenticated capture.

## Build facts that change the bytes

- The table must live in a library crate (rlib) and be used from a module other than the occurrence table.
  A probe built as a single bin crate (PIE) emits 806-byte and 801-byte entries instead (794 and 786 of 807 bytes masked-equal).
- A `type Table2 = FxHashMap<CodeLocation, [u64; 7]>` used only through `black_box(Table2::entry)` does not
  produce this function (no 80-byte entry is emitted); a real `entry(..).or_insert(..)` user in its own module does.

## Inferences and unknowns

- The value type is not recovered. `src/lib.rs` uses a stand-in `Seen` struct of the same size and alignment
  (56 bytes, align 8); the entry body depends only on the key, the hasher and the bucket layout. The fields of the
  real per-location alert record are unknown.
- The alert logger `0x1509b70` itself is not reconstructed here.
- Owner: std `HashMap::entry` instantiated by node115-base; registered as component `foundation`, dependency
  `rust-std`, like its twin.

## Reproduce

    bash research/work-items/RE-002-node115-alert-entry/build.sh OUT_A
    bash research/work-items/RE-002-node115-alert-entry/build.sh OUT_B
    python3 research/work-items/RE-002-node115-alert-entry/census.py --write OUT_A OUT_B
    python3 research/work-items/RE-002-node115-alert-entry/census.py
