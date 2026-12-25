# RE-006 #3915 · Variant A in the order-book sweep, node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Boat base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The checkout reported an
interrupted upstream update with unrelated unstaged files. Checked the child,
parent and reused probe against origin/main `91fcc29cc492e69603a187bfca572386dc39fd7f`
(no input changes). Its catalogue already registers `node115-w2-thinlto-35bd660`
and `node115-re006-obfde-3d987f0`. No address seeds in seed-candidates.json.
The FDE index and readelf agree. No new interval or acceptance credit.

## New connected result

The [variant census](../RE-006-node115-variant-cursor/README.md) already names
eight direct sites across six callers. The [sweep rebuild](../RE-006-node115-orderbook-fde-rebuild/README.md)
already describes the value load and uses a black-box tree search that always
returns a dummy descent. This packet replaces only that placeholder in a
temporary copy of the MIT probe, marking its call unsafe. The new search
actually scans, descends and returns the matched handle or insertion point.
The same post-ThinLTO object now supplies both endpoints of the edge.

* `search.rs` emits 146/146 identical bytes without relocations. Its complete
  sequence occurs once in .text at 0x35bd660. A separate unique 106-byte
  prefix places the caller at 0x3d987f0 before its first relocation.
  Both extents match actual .eh_frame FDEs.
* At 0x3d98859 the call names that compiled search symbol through
  R_X86_64_PLT32 at caller offset 106. Direct binding predicts
  S + A - P = 0x35bd660 - 4 - 0x3d9885a = -8237566. The captured signed
  displacement agrees. No operand was taken from the target to build or
  modify code. Coordinator candidate is this resolved edge only.
* The caller stays 776/834 raw equal. All 774 bytes outside 15 four-byte
  ELF fields agree. The edge explains four differing bytes. The other
  14 fields contain 54 differences, including deque, producer, data, GOT
  and unwind calls. No claim on those bindings or unwind equivalence.
* At 0x3d98833 and 0x3d98847 the root and height come from +0xf8 and
  +0x100. The record at rsp+0x30 receives four words. Comparing its low
  dword to 1 selects zero in r9 on miss or the branch to 0x3d988f3 on hit.
  That path uses node and index to load r9 from node + 0x60 + index * 8.
  Together with keys at +8, count at +0xba and children at +0xc0, this
  supports 11 keys and 11 values in this caller. The child model permits
  22 keys. Its wider bound is not established for this map. No runtime
  enforcement of the 11-key invariant is inferred from search alone.

## Scope and replay

`src/node115-priority-three/variant-a-cursor/Cargo.toml` is a standalone
no_std model. The parent manifest declares no child dependency. `check.rs`
compares the actual child against the new search on fully initialized
synthetic nodes, mapping pointers to ids. It checks all four logical fields
for 27 queries, including both child directions and the internal separator.
This adapter and the raw-pointer probe are packet-only. The probe requires
valid live nodes and does not model malformed pointers. The integrated
allocator shim, opaque peers and throwaway link are never executed. The
only executable run by verify.py is the independent synthetic fixture.
An initial standalone optimized helper emitted 126 bytes with different
register use. The exact result uses the existing sweep ThinLTO profile.

Run from the repo root with Python, Capstone 5.0.7, pyelftools 0.32,
GNU readelf 2.42 and rustc +1.95.0 on x86_64-unknown-linux-gnu.

```sh
p=research/work-items/RE-006-node115-nested-orderbook-037-proof
mkdir -p work/037
python3 "$p/verify.py" >work/037/replay.log
cmp "$p/offline.log" work/037/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/node115-priority-three/variant-a-cursor/Cargo.toml --target-dir work/037/test
```

`offline.log` retains both complete object bodies in hex, actual RELA
records (types 2 PC32, 4 PLT32, 9 GOTPCREL), raw difference offsets,
decoded paths and controls. A bit flip in the captured displacement
at 0x3d9885a survives the relocation mask and fails destination checking.
A flip at 0x3d98904 changes the value offset and fails code comparison.
Both corruptions use private buffers. Child tests passed 8/8. Baseline
`make doctor` passed. Initial `make verify` timed out in packet checking,
then passed on retry (15081 manifests). Integration handles full-suite
validation and upstream synchronization. No captured execution, shared
source edits, registry updates or full order-lifecycle claims.
