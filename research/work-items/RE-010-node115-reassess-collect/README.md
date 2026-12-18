# RE-010 #3924 · ReassessFees parallel collectors

Action-dispatch callers, foundation dependency windows. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `48339de1eee13ce2dd46770cdd6cd688e84707ba`. Static analysis only.
The question was which collection operation connects the two dispatch drivers
to the parallel fee-tier selectors, and whether both copies build from one
specialization.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0, Capstone
5.0.7 and pyelftools 0.33. Only the test build runs, using synthetic inputs.
The two release builds supply unlinked object files.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-reassess-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
RAYON_NUM_THREADS=2 CARGO_TARGET_DIR="$PWD/work/reassess-collect-tests" \
  cargo +1.95.0 test --locked --offline --lib -j4 --manifest-path "$p/Cargo.toml"
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The census runs the following twice from this directory with separate
temporary output directories under work. Use `--write` on the census to
regenerate its binary and JSON archives. Rayon-core 1.12.1 emits two
static mutable reference warnings under this toolchain.

```bash
root=$(git rev-parse --show-toplevel)
CARGO_TARGET_DIR=$(mktemp -d "$root/work/collect.XXXXXXXX") \
  RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all --remap-path-prefix=$root=/src" \
  cargo +1.95.0 rustc --quiet --locked --offline --release -j4 --lib -- \
    -Csave-temps -Ccodegen-units=7 -Cllvm-args=--import-instr-limit=60
```

Two checkout roots produced identical code and unwind data but different
Rust symbol hashes, LLVM numeric suffixes and anonymous Location hashes
despite path remapping. The archive retains the original names. Only when
comparing JSON across builds, the census numbers those three identifiers
by first use in symbol fields. It retains symbol paths, anonymous object
indices and repeated references. The two clean builds in each checkout
must agree on every raw name. This rule changes no code or relocation bytes.

## Evidence

All coordinates are ELF virtual addresses. The census checks complete
FDEs and decodes each caller, collector and bridge through its end. The
direct call fields and their surrounding bytes are in [census.json](census.json).
The caller names follow the [dispatch inventory](../RE-010-node115-action-dispatch-scope/scope.tsv)
and [fee stake analysis](../RE-004-i3913-b-stake/README.md).

| Driver call | Collector FDE, end exclusive | Bridge call | Selector call |
| --- | --- | --- | --- |
| 0x54c726c | 0x5b33240..0x5b335e1 | 0x5b332f2 → 0x5b3cdf0 | 0x5b3cf53 → 0x54c4510 |
| 0x54c7e6c | 0x5b33d50..0x5b340f1 | 0x5b33e02 → 0x5b359e0 | 0x5b35b43 → 0x54c2af0 |

Both drivers then pass the collector output by address to 0x4dbfd70,
at 0x54c727c and 0x54c7e7c. Both collectors initialize the output vector
to (0, 8, 0). At +0xe0 the loop walks at most the list length, follows
links at +24 and adds lengths at +16. Carry reaches the panic site at
+0xf8. Its object R_X86_64_64 file reference and target relative slot
0x64bcae8 both identify core/src/iter/traits/accum.rs line 204 column 1,
including the full compiler revision. A zero total skips the initial
reserve. For each chunk the code unlinks a 40-byte node, copies rows at
stride 48 and releases the old allocation. Remaining nested buffers use
stride 152 on the drop path.

## Implementation and comparison

[The MIT probe](src/lib.rs) combines a slice producer, map and filter_map.
The bridge at 0x5b3cdf0 advances 96 bytes per input, passes a pointer to
input +8 and a 20-byte key at +72, then tests selector result length.
The projection and nonempty filter are an inference from those operations.
The test selector is a stand-in. Release code references an unresolved
selector and is never run. The probe reuses the locked dependency set and
allocator ABI from [bridge jobs](../RE-002-node115-rayon-bridge-jobs/README.md).
Its Cargo graph and ThinLTO choices describe a measurement harness.

The symbol in both builds is Rayon 1.10.0 `from_par_iter::collect_extended`.
Its inlined `ParallelExtend` uses the unindexed list-of-vectors path.
The complete FUNC, enclosing text section and both target FDEs each
measure 929 bytes. [bodies.bin](bodies.bin) stores one compiler body.
The [offline log](offline.log) covers two disjoint ranges, 1,738/1,858
raw bytes equal and 1,714/1,714 equal outside the 36 four-byte RELA
fields. Neither body is raw-equal. All fields use addend -4. The census
records their actual symbols, offsets, PC32/PLT32/GOTPCREL types and
target destinations. No target bytes are substituted. The unwind
comparator reports equal CIE, CFA, personality and LSDA including ten
call-site entries per copy.

The GOT checks cover registry lookup, panic calls, sized free and the
external memcpy slot. The resume PLT stub leads to the _Unwind_Resume
jump slot. Reserve at 0x5963a10, vector drop at 0x5b0f530 and list drop
at 0x567a600 are separate functions. Swapping the two bridge destinations
passes a displacement-only comparison and fails the binding check.
The census also rejects a bit flip at every target byte and an unrelated
symbol at each relocation. The two Rust tests cover offsets, empty and
mixed chunks, ordering and input lengths through 255.

## Results and limitations

Credit both windows only to vendored-crates. No additional first-party
bytes or gate change. The driver, bridge, selector, allocator, library
callees and row builder bodies are outside this comparison. No vtable
reference occurs among the 18 fields. The probe does not establish
original types, linked layout, scheduler behavior or whole-node identity.
The central collector 0x231f240 measures 913 bytes and remains unmatched.
Next isolate the different chunk move and stack layout there and test the
central bridge 0x29fada0 independently.
