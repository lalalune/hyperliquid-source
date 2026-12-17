# RE-012 #3921 · Cleanup of three timed info query results

Component `info-api`, Linux x86-64 node #115, ELF virtual addresses,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `5978c354e7b99cf9945660656bae326472edcff3`. Static only.
The MIT Rust probe in this packet asks which owned fields survive into
the exceptional exits of three queries.

## Observations

[The query map](../RE-015-node115-info-api-query-map/query-map.json) supplies
the names. The verifier follows direct calls from each recorded lock wrapper
into the corresponding 1,639-byte closure, decodes its LSDA and checks the
landing pad at +0x5b2 and four call sites. The first passes rsp+0x40 and
calls the destructor of a prefixed result. The remaining three call two
separate destructors without that prefix. Both independently give the same
tree, deque, deallocation slot and unwind destination for each row.

| Query | Closure | Cleanup call | Complete prefixed FDE | Stride |
|---|---|---|---|---:|
| perpCategories | 0x2a3f080 | 0x2a3f63a | 0x29e7f70..0x29e7fe3 | 48 |
| perpConciseAnnotations | 0x2a46780 | 0x2a46d3a | 0x29e87b0..0x29e8823 | 96 |
| tokenConciseAnnotations | 0x2a5b250 | 0x2a5b80a | 0x29e8b80..0x29e8bf3 | 80 |

A negation that overflows on the word at +16 selects the tree at +24.
Otherwise the code drops the deque at +16 and frees its buffer only for
nonzero capacity, including on unwind. The two annotation deque helpers
each have two edges to **0x24b5ae0..0x24b5b8d**. That routine frees a
byte buffer at +0, checks the optional buffer at +48 for the absent or
zero-capacity cases, then walks 24-byte owned values in the vector at +24
and frees the backing storage. The lengths, offsets and calls are observed.
The inferred names, prefix meaning, Result model, u64 key and String types
are layout hypotheses. Other source types can compile identically.

## Comparison and controls

[census.json](census.json) retains ELF frame coordinates, compiler bytes,
relocations, differences, destinations, CFI, LSDA and source digests.
[bodies.bin](bodies.bin) contains the four placed compiler sections.
The input objects agree at 442/518 bytes with all 76 differing bytes in
19 compiler relocations. Each field uses S + A − P with A = −4, PLT32
for direct code and GOTPCREL for the allocator slot. All four complete
extents agree raw after placement, with zero remaining masks. CFI programs
agree allowing one four-byte DW_CFA_nop alignment suffix. The three
16-byte LSDA headers and call-site tables agree exactly, including
the cleanup at +0x4f. The value drop has no LSDA. CIE pointers, personality
identity and global exception layout remain open.

Six collection helpers (1,377 B) also match after placement. These checks
use the three existing dying_next addresses (0x2440700, 0x2442070,
0x2443690, RE-002-node115-wave20-mono-link), the shared value drop and
its tree twin. Those helper placements are target-informed. No helper
windows or existing peer addresses are added. The tree's Dropper at
0x2439c80 has the same placed layout as the annotation value but the
actual rebuilt tree Dropper is 176 B versus 173 B. This mismatch is
retained separately and the twin earns no credit. The downstream iterators
are not rebuilt as part of this claim.

Every compared body rejects a one-byte shift, a one-bit mutation at each
position and a +1 error in each destination. The [array control](array-control.txt)
keeps the three outer sizes at 115 B but replacing the annotation with
three strings loses both annotation helper pairs. Its non-category tree
sizes are 256 and 315 B instead of 179 and 250 B, and deque sizes are
309 and 343 B instead of 176 and 249 B.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, the locked
Cargo cache, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use fresh
build directories. No captured program or probe runs. See [offline.log](offline.log).

```sh
p=research/work-items/RE-012-info-query-cleanup-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/q1 work/q2; do
  CARGO_TARGET_DIR="$PWD/$d" cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" -j 4 --locked --release --offline -- -C save-temps
  python3 -B "$p/census.py" "$d"
done
mkdir -p work/array/src
cp "$p"/Cargo.* work/array/
sed '/^const _: () = {/,/^};/d;s/, Annotation>>();/, [String; 3]>>();/' "$p/src/main.rs" > work/array/src/main.rs
CARGO_TARGET_DIR="$PWD/work/qarray" cargo +1.95.0 rustc --manifest-path work/array/Cargo.toml -j 4 --locked --release --offline -- -C save-temps
nm -SC work/qarray/release/deps/query_cleanup*query_cleanup*.o | grep -E ' (T|t) (core::ptr::drop_in_place<query_cleanup::Timed|<alloc::collections::(btree::map::BTreeMap|vec_deque::VecDeque).* as core::ops::drop::Drop>::drop$)' | sort | diff - "$p/array-control.txt"
python3 -B -m unittest tests.test_register_census_delta tests.test_info_api_query_map_115
make verify catalogue-check
```

No identity gate requested. There are no vtables in these four bodies.
The surrounding closures, timer data and dispatch graph remain outside
the window denominator. Next, compare the producers of the prefixed values
and their normal return paths in the three closures.
