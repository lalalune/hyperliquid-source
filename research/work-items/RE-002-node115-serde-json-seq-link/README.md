# RE-002 · JSON strings and sequences in waves 13, 14 and 20 A

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

This group contains 26 remaining JSON functions from the [wave 13 harness](../RE-002-node115-rmp-serde-json-monomorph-census/README.md), 59 from [wave 14](../RE-002-node115-ser-encode-wave14-census/README.md) and 61 from [wave 20 A](../RE-005-node115-wave20-serde-json-a-census/README.md). Exclude the entire prior [shared](../RE-002-node115-serde-json-shared-link/README.md) and [helper](../RE-002-node115-serde-json-helper-link/README.md) groups, including partial and unchanged rows. This removes 181 shared wave A identifiers. Every selected FDE differs from its original compiled body in the registry at `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

| Result | FDEs | Original equal bytes | Direct references | Including trials | Total bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Complete | 62 | 10,239 | 10,559 | 11,016 | 11,016 |
| Partial | 81 | 26,903 | 28,129 | 29,755 | 30,254 |

**Every complete body uses at least one placement trial.** The 62 comprise 41 string emitters, 18 struct-end methods and three map entry serializers. Three other bodies are unchanged and retained in the partial report's `untouched` list. The closest three partials differ in two bytes each at IDs ending in `2ebfeb0`, `2ec2f40` and `474c040`. The unbounded-depth sequence family remains partial.

## Evidence

Rebuild 31 named compiler templates using the published, locked crate harnesses. Verify each complete target FDE and compiler section, including the unresolved hash and typed relocation vector. The same helper search as in the earlier JSON groups resolves unique imports, GOT slots and helper destinations. Its trials use independently disassembled references outside this group to choose among multiple compatible copies, matched source locations and the independently checked reader error wrappers. Methods named for synthetic harness types remain open, as do incompatible calls. No measured operand supplies its own address.

Of 1,091 fields, 389 direct and 557 trial placements agree. The linked rows have 82 direct and 127 trial fields. Adding eight to each accepted address causes 221 differing bytes in complete callers and 767 in accepted fields of partial callers. Keep 145 unresolved fields in their original compiler form, including all 81 rejected trial predictions and 24 stand-in calls. `linked-code.bin` and `partial-code.bin` contain the placed compiler sections in report order. No masks apply to the complete comparisons. Unresolved dispatches, concrete generic types and the full original build remain open.

## Offline replay

Use Rust 1.95.0, Python 3.14 with pyelftools 0.33 and Capstone 5.0.7, with the crates already cached. The reader source check also expects the checksum-pinned 1.0.140 JSON archive. Repeat using fresh target directories to verify reproducibility. These steps do not execute any compiled harness or captured binary.

```sh
set -e
p=research/work-items
packet=$p/RE-002-node115-serde-json-seq-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
build_json_harness() {
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
      --target "$target" --target-dir "$tmp/$1" --manifest-path "$p/$2/harness/Cargo.toml"
}
build_json_harness dec RE-002-node115-rmp-serde-json-monomorph-census
build_json_harness enc RE-002-node115-ser-encode-wave14-census
build_json_harness seq RE-005-node115-wave20-serde-json-a-census
d=$target/release/deps
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/dec/$d" "$tmp/enc/$d" "$tmp/seq/$d"
```
