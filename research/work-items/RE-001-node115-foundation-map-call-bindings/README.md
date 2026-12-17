# RE-001 Integrated L1 map entries and their call targets

The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The source baseline is `043140db1f03cf49f10d462436a5f385ad28abb3`. This packet checks whether the normal Cargo library produces the 79 entry bodies attributed by the [standalone map packet](../RE-001-node115-foundation-l1-map-byte-matches/README.md), then follows their relocated operands.

## Findings

Taking function pointers to the public map and B-tree methods using the 24 retained layouts reproduced 17 of 79 bodies before the change. Inlining `OccupiedEntry::into_mut` and `VacantEntry::insert_entry` reproduced all 79. The remaining build inputs were identical. The harness imports the methods from the integrated library. Its candidates must be defined in the production `node115_base::l1_map` namespace.

The complete functions span 19,901 bytes, including 18,562 equal bytes before normalization. The 369 four-byte ELF relocation operands cover every difference. Of the 79 windows, 53 have one compatible source symbol, 25 have two and one has six. Layout witnesses do not uniquely determine the private types. The per-witness raw differences, source hashes, destination hashes and addresses are in [bindings.json](bindings.json).

| Parent operand | Sites | Independent check |
| --- | ---: | --- |
| Panic message | 79 | Each linked 20-byte string matches the compiler's referenced data, either `Out of bounds access` or `occupied entry index`. |
| Panic location | 79 | Each linked path and line/column matches the prior target evidence. The new source has a distinct path and line/column. Both are recorded per witness. |
| Panic handler | 79 | Source names `core::option::expect_failed`. Every target GOT displacement reaches slot `0x64df770`, which resolves to `0x1680bd0`. |
| Direct helper call | 132 | The target instruction reaches 128 distinct FDE starts. Four calls reach the two 566-byte `VecDeque::wrap_copy` bodies at `0x24db830` and `0x580c610`. Each agrees in 539 raw bytes and all bytes outside actual object relocations. |

The other 128 direct calls comprise 62 B-tree insertions, 62 deque insertions and four B-tree removals according to the source objects. Their complete rebuilt bodies differ from the corresponding target FDEs. The packet retains the observed sizes and hashes. The inner relocations of `wrap_copy`, differing panic metadata, and nominal layout identities remain open. These 79 entry intervals were already counted in foundation coverage. This packet adds zero registered bytes.

## Wave 20 callers and methods

The [second census](../RE-012-node115-wave20-fp-base-node-forks-census/README.md) supplied 35 layout witnesses. The replay imports the integrated map for all of them. It reproduces 54 complete library methods and three caller bodies that borrow an occupied entry, spanning 19,226 bytes with 18,142 raw equal. The two sets of intervals are disjoint. The [second set of bindings](wave20.json) retains all candidate symbols. Fifty-five windows have one compatible symbol, one has two and one has three.

The integrated occupied insertion replaces the value through a mutable reference and returns the old value. The vacant insertion returns a reference through the inserted entry. With ordinary inline hints on vacant insertion, the consuming map insertion missed both 0x4dd0520 and 0x4dd9ad0. Forcing this small wrapper inline recovered both. At 0x2daed00 and 0x2dafc10 the borrowed form has two distinct panic locations, 64:17 and 60:13. At 0x4dd3180 the two linked references both point to 64:17. Its original Rust spelling remains ambiguous. The borrowed form is a replay caller of the public entry API.

The 295 operands include 60 messages, 60 locations, 60 expect handlers, three cleanup handlers, two unwind imports and 110 internal helper calls to 105 starts. The last group includes 50 insertions for each collection, five map lookups, three drops, one B-tree removal and one deque wrap copy. Only the wrap copy at 0x45767a0 reproduces the entire helper outside its relocations (722/758 raw). This comparison adds no coverage to the registered Wave 20 intervals.

## Reproduce

From the repository root with Linux x86-64 rustc 1.95.0, run the following twice with distinct Cargo target directories. The build reads only local dependencies. The verifier authenticates the full target before inspecting the prior windows and reads their boundaries from the captured ELF.

```sh
packet=research/work-items/RE-001-node115-foundation-map-call-bindings
export CARGO_HOME="$PWD/work/foundation-map-identity/cargo-home"
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
for build in a b; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-map-identity/replay-$build"
    cargo +1.95.0 rustc --manifest-path src/node115-base/Cargo.toml --lib --release --offline --locked -- --emit=obj
    rustc +1.95.0 --crate-type=lib --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        --emit=obj -o "$CARGO_TARGET_DIR/roots.o" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
        --extern "node115_base=$CARGO_TARGET_DIR/release/libnode115_base.rlib" "$packet/roots.rs"
    python3 "$packet/verify.py" "$CARGO_TARGET_DIR/roots.o" --controls
    rustc +1.95.0 --crate-name roots --crate-type=lib --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=1 --emit=obj -o "$CARGO_TARGET_DIR/wave20.o" \
        -L "dependency=$CARGO_TARGET_DIR/release/deps" \
        --extern "node115_base=$CARGO_TARGET_DIR/release/libnode115_base.rlib" "$packet/wave20.rs"
    python3 "$packet/verify.py" "$CARGO_TARGET_DIR/wave20.o" --wave20 --controls
done
```

For the baseline, compile the same roots against the library with just those two inline attributes omitted and use `--summary-only`. Controls reject an opcode change, a substitution of the other 20-byte panic literal, and a one-byte displacement of the panic slot. The last two still pass a relocation-only body comparison. See the [offline check results](validation.txt).
