# RE-001 L1 map lookup, entry and insertion

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This replay compares the production [L1Map](../../../src/node115-base/src/l1_map.rs) and its representation switches. The earlier [map search](../RE-001-node115-foundation-map-search/README.md) established the search at `0x24c5280`. The [direct removal](../RE-001-node115-foundation-map-demotion/README.md) exposed the shared conversion back to deque storage.

## Linked observations

The complete 995-byte entry function at `0x2dbaf90` compares length with 32 at `0x2dbafbf` before the ring search. A smaller tree converts to a sorted deque. On the small path the call at `0x2dbb0ee` reaches `0x24c5280`. A miss with length greater than 63 at `0x2dbb0fc` leads to tree construction. A hit at 64 keeps the ring. Both size comparisons and the linked search are checked separately. The earlier single-object entry probes inlined considerably more collection code. The ThinLTO build with function pointers now reproduces the parent and the complete search. Four layouts agree here, including the u64 key and u64 value probe.

The 318-byte insertion at `0x4dd0ec0` uses `0x4dc10c0` for entry and `0x51ef880` for tree insertion. A u64 key with a 21-byte value reproduces all three. The 309-byte insertion at `0x4dd0520` reaches `0x4dc2d80` and `0x51f0760` with the 20-byte key and u64 value layout. This second parent was already credited in Wave 20. The [tests](../../../src/node115-base/tests/map_search.rs) insert in reverse order, replace at capacity, cross the promotion threshold, update in place and remove down to 31 entries for both layouts.

## Comparison and limits

The [probes](roots.rs) retain four method pointers for each of 181 cases, including alternative orderings and allocation layouts. The [verifier](verify.py) checks every pointer relocation and compares full production functions to complete executable FDEs. The four-byte prefix filter contains no masked bytes. All remaining differences must be in four-byte fields listed by the compiler's ET_REL object. Each accepted lookup or entry must also match its actual deque search, including memcmp import slots. Both insertions must match the called entry under the same layout and the tree insertion helper. The [raw records](records.json) keep all eligible labels. The selected label maximizes matching calls, with lexicographic tie breaking.

| Compared method | New functions | Previously registered |
| --- | ---: | ---: |
| L1Map::entry | 82 | 0 |
| L1Map::get or get_mut | 17 | 0 |
| L1Map::insert | 1 | 1 |
| Vec collection builder | 58 | 12 |
| Deque search | 0 | 61 |
| Tree insertion | 0 | 2 |

The 100 new production functions span 91,631 bytes with 88,489 raw equal. The additional 58 rust-alloc functions span 37,931 bytes with 35,012 raw equal. The 76 previously registered intervals have separate recheck records. All 17 lookup functions accept shared and mutable pointers. The chosen get label does not resolve mutability. The nominal private types remain unknown.

The 101 production bodies have 858 fields. The verifier checks the 202 GOT references, 164 PLT unwind calls and four bounds operands. The bounds message agrees and the target Location is `base/src/l1_map/entry.rs:64:17`. The reconstructed Location differs. Of the 488 other calls, 186 agree on complete bodies after masking. Tree construction at `0x23a6350` has 397 bytes versus 396 in the selected build. Other differences include iterator cleanup and both 254-byte deque insertion targets with 253-byte source witnesses. Allocation, panic and unwind endpoints are binding checks only. Remaining callees, inner references, data layout and full component identity remain open.

## Reproduce

Use Linux x86-64 Rust 1.95.0 and the offline locked dependencies of the [map helpers](../RE-001-node115-foundation-map-helpers/Cargo.toml). New code is MIT. The Rust sysroot is MIT OR Apache-2.0 and the allocator keeps its upstream license. Only reconstructed tests execute. The [offline log](validation.txt) records both builds and controls for the two threshold immediates and a redirected search call.

```sh
packet=research/work-items/RE-001-node115-foundation-map-lookup
helpers=research/work-items/RE-001-node115-foundation-map-helpers
for build in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$build"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$helpers/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    d=$CARGO_TARGET_DIR/release/deps
    out=work/foundation-wave20-integrated/demote-look$build
    mkdir -p "$out"
    rustc +1.95.0 --crate-name demote --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps --out-dir "$out" \
        -L "dependency=$d" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/roots.rs"
    python3 "$packet/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test map_search
```
