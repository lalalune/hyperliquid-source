# RE-002 · Serde private Content and flattened JSON fields

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [probe](probe/src/main.rs) deserializes nested untagged enum
variants and a flattened field through serde 1.0.229 and serde_json
1.0.154. It registers tikv-jemallocator 0.6.0 in the [library](probe/src/lib.rs).
The [lock](probe/Cargo.lock) pins dependencies. Upstream licenses apply.

The [compiler bodies](source-code.bin) and [linked output](linked-code.bin)
cover ten complete FDEs from 0x5c4e5e0 through 0x5c4efd2 exclusive.
Five new entries add 1,625 bytes. Five existing entries cover 853
bytes. All comparisons use the full code without masks.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c4e5e0 | Debug reference | 16 | 19 | 1 |
| 0x5c4e600 | Display reference | 16 | 19 | 1 |
| 0x5c4e620 | Content pair drop | 49 | 60 | 5 |
| 0x5c4e660 | Content pair vector drop | 197 | 219 | 9 |
| 0x5c4e740 | Content drop | 419 | 445 | 8 |
| 0x5c4e900 | Content vector drop | 152 | 172 | 6 |
| 0x5c4e9b0 | flat_map_take_entry | 285 | 298 | 4 |
| 0x5c4eae0 | content_clone | 992 | 1,082 | 28 |
| 0x5c4ef20 | ExpectedInMap::fmt | 68 | 82 | 4 |
| 0x5c4ef80 | ExpectedInSeq::fmt | 68 | 82 | 4 |
| Total | | 2,262 | 2,478 | 70 |

## Placement evidence

The ten compiler lengths identify one aligned sequence of FDEs.
No measured code or operand participates in placement. Nine disjoint
compiler witnesses, a [Value caller](../RE-002-node115-json-ordered-value-link/)
and a [custom error](../RE-002-node115-json-error-adapters-link/) supply
the remaining helper addresses. The 19-byte allocation error helper
admits two candidates, one immediately before the unique raw vector
handler. The custom error identifies the unsigned formatter GOT
slot among two aliases. The four expected-length strings are unique.
The 21, 4 and 22 relative labels rebuild three consecutive jump tables
at 0x945058, 0x9450ac and 0x9450bc, ending at the sequence literal.

The vector drop machine code also matches earlier layout representatives.
The final 82-byte entry was previously associated with serde_yaml.
Its raw compiler bytes also match serde's ExpectedInSeq, whose
sequence text and surrounding Content methods agree with this layout.
The type and crate attribution remain inferences. Existing registry
identifiers are retained.

## Allocator control and limits

The library allocator compiles two content_clone references to the
39-byte allocator helper at 0x15cebb0 through the GOT slot at
0x64e1710. The same probe with the declaration in main.rs produced a
1,082-byte compiler section with SHA-256
`337f37b9b89357f6a69035866f0898f79322f0f1566512f2bda0594aba5a2e2e`.
Its PLT32 fields at offsets 311 and 552 cannot reproduce the observed
indirect calls. The accepted library configuration produces GOTPCREL
fields at 312 and 553. This distinguishes the probes without proving
the node's original workspace structure.

The [comparison](linked-comparison.json) records all 43 GOTPCREL,
20 PLT32 and 7 PC32 fields. Displacing each binding by eight failed
with 74 differing bytes in total. All 724 alternatives failed with
1,432 differing bytes. Ten shifted windows and all 2,478 source
perturbations failed or invalidated their relocation. The five LSDA
comparisons cover 248 bytes. Full exception behavior remains open.

## Offline replay

Use Rust 1.95.0, Python 3.14, Capstone 5.0.7 and an offline Cargo
cache for the locked dependencies. Run from the repository root.

```sh
set -e
p=research/work-items/RE-002-node115-json-content-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To repeat the allocator control with the same lock and probe input,
continue from the previous commands.

```sh
control="$out/control"
mkdir -p "$control/src"
cp "$p/probe/Cargo.toml" "$p/probe/Cargo.lock" "$control/"
sed "/extern crate json_content_check;/r $p/probe/src/lib.rs
/extern crate json_content_check;/d" "$p/probe/src/main.rs" >"$control/src/main.rs"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked \
    --manifest-path "$control/Cargo.toml" --target-dir "$control/target"
objdump -dr "$control"/target/release/deps/json_content_check-*.serde-*.rcgu.o.rcgu.o \
    | grep 'R_X86_64_PLT32.*rust_alloc'
```

The [offline log](offline.log) covers both clean builds. Neither the
generated probe nor the captured binary was executed.
