# RE-007 #3920 · DEX registry filtered keys

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment reference `96123f3d0b4046c625a70361732835c35dad9207`.
Checkout at first inspection `04440a314c2fd3c12b49c4731ebc07161f27158d`.
The workspace, #3916 packet and window shard have no Git delta between these revisions.
Evidence only for dex-registry, DEX metadata and clearinghouse registry. No gate requested.

## Observed caller binding

All addresses are ELF VAs. The verifier resolves seven starts through
.eh_frame_hdr and checks their .eh_frame PC and range using the zPLR CIE.
The three callers previously listed in RE-007-i3916-dex-registry-l1map-filter-keys
share a selection rule absent from the standalone reader.

| Caller | Filter call | Iterator at rsp+ | Output at rsp+ | Common continuation |
|---|---|---|---|---|
| 0x2a84e60 | 0x2a84fd7 → 0x22b2120 | 0x550 | 0x280 | 0x2a84fdc |
| 0x5582180 | 0x55822f9 → 0x5aca0f0 | 0x490 | 0x228 | 0x55822fe |
| 0x5585290 | 0x5585409 → 0x5aca0f0 | 0x490 | 0x228 | 0x558540e |

* Entry r8 == 1 selects the map at entry rsi + 0x6c8 (r13 base).
  A first word of 1<<63 selects the tree construction. The next word at
  +0x6d0 determines tag 0/1 and whether to read the count at +0x6e0.
  The other arm constructs tag 2 with three 184-byte address scales
  and four slice endpoints. Both pass the same 72-byte stack slot in rsi.
* For r8 != 1, r9 is saved in rbx. The successful eight-byte allocation
  through slot 0x64df480 receives that word. Stores of (1, pointer, 1)
  at the output slot followed by a jump past the filter bind this to a
  singleton Vec even without testing the map predicate. The register
  meanings above are machine-level observations. Valid source discriminants,
  business names and whether this key is checked elsewhere remain open.
* Both calls at reader +0x93 and +0x203 reach the corresponding 551-byte
  tree helper, 0x238aaf0 or 0x51380a0. Already catalogued in dep-rust-alloc-02,
  these corroborate the layout independently of the ring. At helper +0x1d1,
  rax = node + 0x798 + 8*i and rdx = node + 176*i. The readers compare
  [rdx+0x48] to zero and load [rax] on acceptance. The direct ring checks
  use row +0x50. This identifies word 9 without identifying the value type.

## Why the two 813-byte comparisons differ

[offline.log](offline.log) gives raw equal counts 727 and 728, all differing
non-relocation offsets in hex, and local branch traces. Each comparison reads
the #3916 rustc 1.95.0 ThinLTO body and the actual ELF, verifies both body
hashes, and excludes only seven four-byte fields at +94, +125, +204, +2a9,
+301, +321 and +329 hex from the non-relocation count. No offset list is
taken from the catalogue.

* Before the first acceptance, +a9 clears eax. The node computes rdx = rax+8
  without dereferencing it. The saved Rust code omits this LEA. Both test zero
  and write (0,8,0) at +b4 or +b0 then jump to +2e3. Four incoming branches
  shift with those stores.
* After acceptance the node jumps from +221 to +1ef to share the LEA and
  +208 null test. Rust duplicates the test after +221 and +1f3. Both reach
  +2d2 for exhaustion and +211 for a non-null row. Only the latter reads
  the value. The extra rdx on exhaustion is dead under the result-pointer ABI.
  The verifier traces both outcomes and checks every one of the 61 differing
  bytes per side belongs to these paths, their incoming branches or NOPs.
  Inverting JE at +20b in memory preserves instruction length and target
  but fails the path check for each copy.
* Under valid non-aliasing iterator storage the mixed ring slow paths are
  themselves redundant. Tag 2 goes straight to +ec or via +19a to +252.
  Reaching the ring fallthrough at +40 or +1b0 would require a non-2 tag
  to become 2. The tree helper writes 1 at +ce, with the vector zero store
  through rcx pointing to iterator +0x10. Reject retries reload the tag.
  Ordinary ring exhaustion still uses the shifted empty result via +10d.

This explains a local control-flow difference. Both windows remain unmatched.
Helper equivalence, allocator and unwind closure, the exact Rust source shape
producing shared checks and whole-node equivalence remain unproven. Next
question is which upstream producer sets r8 and supplies the singleton key.

## Offline replay

From repository root with Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33
as tested on macOS arm64. Only the independent Rust probe runs native code
under test. No captured executable was run.

```sh
p=research/work-items/RE-007-i3920-late25-filter-keys-lead-proof
python3 -B "$p/verify.py" >work/recheck
diff "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The workspace at src/node115-dex-registry-l1map-filter-keys has a jemalloc
binary exercise harness. Its populated map goes through unfiltered keys.
The following separate probe calls the actual library filter. Adjacent
words stay nonzero and only bit 63 of word 9 distinguishes accepted rows.

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/work/target"
cargo +1.95.0 test --offline --locked -j1 --workspace --manifest-path src/node115-dex-registry-l1map-filter-keys/Cargo.toml
cat >work/probe.rs <<'RS'
use dex_registry_filter_keys::{keys::{filtered_keys, Value176}, l1map::L1Map};
use std::collections::{VecDeque, BTreeMap};
fn row(i: u64) -> (u64, Value176) {
    let mut v = [u64::MAX; 22];
    v[9] = if i % 2 == 0 { 0 } else { 1 << 63 };
    (i, Value176(v))
}
fn main() {
    let mut q = VecDeque::with_capacity(8);
    assert!(filtered_keys(&L1Map::Ring(q)).is_empty());
    q = (0..8).map(row).collect();
    for _ in 0..3 { q.pop_front(); }
    q.extend((8..11).map(row));
    assert!(!q.as_slices().1.is_empty());
    assert_eq!(filtered_keys(&L1Map::Ring(q)), [3,5,7,9]);
    assert!(filtered_keys(&L1Map::Tree(BTreeMap::new())).is_empty());
    let t = (0..32).rev().map(row).collect();
    assert_eq!(filtered_keys(&L1Map::Tree(t)), (1..32).step_by(2).collect::<Vec<_>>());
    assert!(filtered_keys(&L1Map::Ring(VecDeque::from([row(0)]))).is_empty());
    println!("Rust empty ring/tree, wrapped ring, 32-row tree, all rejected: pass");
}
RS
d=work/target/debug/deps
rustc +1.95.0 --edition=2021 work/probe.rs -L dependency="$d" --extern dex_registry_filter_keys="$(ls "$d"/libdex_registry_filter_keys-*.rlib)" -o work/probe
work/probe
mkdir -p work/tmp
TMPDIR="$PWD/work/tmp" python3 -B tests/test_dex_registry_l1map_filter_keys_115.py
```

Both workspace members built offline with the locked dependencies and had
zero built-in tests. The probe passed empty ring, empty tree, wrapped ring
(keys 3,5,7,9), 32-row tree (odd keys in order) and single rejected row.

The scoped Python suite passed committed-body and shard checks (2/3).
`test_rebuild_is_identical` failed with `no post-ThinLTO codegen-unit objects`.
The #3916 build selects ELF objects after native cargo build on a Mach-O
host. A linked Linux ThinLTO rebuild and two-build identity were not verified
here. The static replay uses the independently hash-checked committed Linux
objects' function bodies. The native probe checks Rust behavior only.
