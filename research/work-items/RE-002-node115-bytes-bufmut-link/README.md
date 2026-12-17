# RE-002 · Integer and float writes in bytes::BufMut

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static analysis. Every registered bytes window from the [wave 18 REVM census](../RE-002-node115-revm-alloy-wave18-census/README.md) is included. The pinned registry baseline is `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

| Reserve implementation | Complete FDEs | Original equal | Final equal | Shift mismatches |
| --- | ---: | ---: | ---: | ---: |
| 142 bytes | 170 | 15,526 | 16,338 | 230 |
| 127 bytes | 28 | 2,586 | 2,680 | 36 |

All 198 complete functions agree across **19,018 unmasked bytes**, a gain of 906 over the 18,112 original equal bytes. All 258 fields have direct placements. No trials, rejections or partial callers remain in this subset. Results provide compatible implementations of these methods only. Other bytes code, the original crate version and whole-node equivalence remain open.

## Source and independent placement

* Verify the crates.io checksum for [bytes 1.11.1](https://crates.io/crates/bytes/1.11.1). Compile the release without edits. [writer.rs](writer.rs) exposes a `Vec<u8>` as a mutable `BufMut` trait object so rustc emits the actual methods. No hand-written substitute implements the methods. The split build uses eight codegen units. The mixed build uses one unit and also instantiates `Vec<u64>::reserve`. These produce all fourteen measured unresolved templates and the same source relocation geometry with two different reserve implementations.
* A third build, a single codegen unit with the byte vector alone, produces a 111-byte reserve and fails to reproduce any of the fourteen measured templates. The report retains this negative build's method sizes and hashes. No target field was used to change compiler bytes.
* Parse real FDE extents. Require entire ordered groups to match the emitted sequence of source hashes, with consecutive FDEs and 16-byte section alignment. Two additional methods occur in each group, the 18-byte `has_remaining_mut` and a 74-byte one-byte writer. These are outside the registered subset. The twelve groups with 16 functions and two groups with 17 correspond to the two observed compiler orders. Little-endian and native-endian variable-width implementations have identical unlinked bodies on this platform. Do not infer a unique alias or original codegen unit from that identity. Method order and reserve specialization are tested separately.
* In each group, check all unrelocated bytes and the entire reserve binding of the outside one-byte writer. Require the measured compiler methods to reference its exact same reserve definition. Match that helper against both source specializations. It must have a unique compatible size and a separately verified body, either in the pinned registry or in the [short reserve packet](../RE-002-node115-fmt-string-link/README.md). The outside methods and helpers receive no credit.
* Verify the named memcpy import. The compiled `bytes::panic_does_not_fit` has one compatible FDE at 0x161dc90 and one GOT slot at 0x64df890. These resolve the remaining 30 memcpy and 30 panic calls. Freeze all placements before comparing any measured operand. Apply signed little-endian `S+A-P` to the unresolved fields and compare every function byte.
* Moving every destination by eight bytes breaks all 258 fields and changes 266 bytes. Substituting a different source-compatible same-size reserve body fails all 198 calls with 749 unequal bytes. The comparison retains those wrong operands and per-FDE raw results.

## Replay

Rust 1.95.0, GNU ar, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Use a cached [source archive](https://static.crates.io/crates/bytes/bytes-1.11.1.crate). Each replay creates independent output directories for the crate and three probe configurations. No probe or node executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-bytes-bufmut-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
for run in 1 2
do
  mkdir "$tmp/build-$run"
  TMPDIR="$tmp/build-$run" python3 -B "$packet/rebuild.py" "$tmp/registry.json" \
    "$HOME"/.cargo/registry/cache/*/bytes-1.11.1.crate
done
```
