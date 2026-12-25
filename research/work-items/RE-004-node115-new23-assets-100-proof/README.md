# RE-004 #3908 · #115 bounded L1Map key collection

Base 989d665b6bf56d0d1cff0bdaa12b744fb720b766, Linux AMD64 node
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker new23-assets-100. Static target analysis only.

The new Cargo example `src/node115-assets-l1map-key-chain/l/examples/guarded_keys.rs`
connects the existing ck_b collector to the guarded extension loop. The only
other changes are this packet's verifier, log, manifest and README. The
original RE-007-i3916-assets-l1map-key-chain packet hashes the existing units.
They remain intact. In l/src, l1map.rs delegates next and size_hint to the
ring or tree (both exact remaining counts), keys.rs maps before chaining in
ck_b, and lib.rs supplies exercise and reserve users. ck_a chains first and
was a negative match in RE-007. b/src/main.rs uses tikv-jemallocator 0.6.0.
The locked library dependencies include serde 1.0.229, rmp 0.8.14,
rmp-serde 1.3.0 and serde_json 1.0.154. No serialization is inferred here.

## Caller evidence

The RE-001-node115-function-owners table calls all three assets leads by
inlined location. The current catalogue registers the collectors as assets
and has no window starting at these three callers. The seed list is empty.
Actual .eh_frame_hdr lookups and FDE initial locations and ranges agree with
work/index/node-115-fde.tsv. Addresses below are hexadecimal.

|caller FDE|entry cmp|collect xref → target|extend xref → target|size exit|continue|
|---|---|---|---|---|---|
|2c47660..2c4d2e9|2c47d4d|2c47e99 → 22b2a70|2c4826f → 2317530|2c479a3|2c482c0|
|55aca20..55b271b|55ad10c|55ad258 → 5aca580|55ad62f → 5b2bee0|55acd63|55ad680|
|55b2720..55b841b|55b2e0c|55b2f58 → 5aca580|55b332f → 5b2bee0|55b2a63|55b3380|

Observed after cmp r13d,0x1a2 falls through the jne. The two map addresses
are base+8 and base+0x28. Their +0x18 qwords are compared unsigned with
0x2710 before calling 2d55b30 or 4da3a70. Both 191-byte iterator bodies read
+0x18 on the nonempty tree and ring paths. Two 72-byte iterator records at
rsp+0xf0 and rsp+0x138 feed the collector, whose output is at rsp+0x190.
Base+0x70 is checked separately after collection. Zero skips the loop.
Base+0x68 supplies the first map pointer. The first +0x18 check uses ja.
The loop subtracts 32 from count shifted left five, extends the same vector,
tests remaining bytes, then checks current+0x38 with jbe back to the iterator
setup for the next 32-byte map. The verifier checks control transfers and
selected data moves including the iterator copies, omitting flag bookkeeping.
Late failures free nonzero capacity via sdallocx with capacity times eight.
The common exit sets r13w to 0x158 and writes that word at +16 and byte 15
at +0. The successful edge reloads vector capacity, pointer and length.

Inference limited to this stage. The five guards constrain each map and the
number of additional maps separately. No combined limit occurs in this slice.
The example returns just the observed exit fields or the intermediate vector.
It retains the u64/V40 stand-ins. RE-001-node115-alloc-l1map-key-extend used
a different key layout with the same 48-byte stride. Neither concrete type,
business meaning, later validation, unwind equivalence nor full caller
identity is established.

## Collector placement candidates

For coordinator review, upgrade existing 22b2a70 and 5aca580 only. Each
1418-byte FDE has 1374 non-field bytes equal. The unlinked object differs
at 39 and 38 bytes respectively. All 22 four-byte fields satisfy the signed
ELF displacement equation independently, yielding 2836/2836 accounted bytes
without modifying images or using collector operands as placement inputs.
No new caller byte credit or gate change.

* In each caller the disjoint extend callee supplies two direct calls.
  Its reserve and BTreeMap next destinations have exact registered bodies
  (142 and 535 bytes, checked by digest and label). This selects the pair
  for that caller. The local V40 tree next is only 532 bytes. This is
  placement against registered peers, not a rebuild of that helper.
* Reverse R_X86_64_RELATIVE lookups in .got use exact registered jemalloc
  malloc/sdallocx and RawVec handle_error bodies. memcpy uses GLOB_DAT.
  _Unwind_Resume uses .rela.plt order and its PLT jump slot. For every
  object PLT32 or GOTPCREL field, verify destination + addend − field VA.
  offline.log includes the complete freshly built collector hex, ELF RELA
  offsets/types/addends/symbols, target xrefs, branch disassembly and results.
* Swapping either extension peer fails at +43. Corrupting the decoded malloc
  relocation symbol to memcpy fails at +594. No machine code is patched.

## Replay from repository root

```sh
p=research/work-items/RE-004-node115-new23-assets-100-proof
python3 "$p/verify.py" >work/replayed100.log
cmp "$p/offline.log" work/replayed100.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -m unittest tests.test_assets_l1map_key_chain_115
```

The verifier uses pyelftools 0.32, Capstone 5.0.7, rustc +1.95.0 and fresh
work/ output. Both Cargo calls use --release --locked --offline -j2 with
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings".
It builds --bin recon from the workspace then runs --example guarded_keys
from l. The 19 synthetic cases compare the decoded thresholds and exit
fields at 9999/10000/10001 in all five positions, empty and mixed inputs,
and 40000 combined keys. Successful results additionally check reference
identity and order against raw wrapped VecDeque and BTreeMap traversal,
including duplicate values across maps. Only independent Rust is run.

make doctor passed. make verify failed on
src/node115-agent-erase-state/nonce.rs at f9da05f51bbdb6ffc24375b003743eac78660f8a
and on src/node115-frame-stream/src/lib.rs at the refreshed base (packet
digest mismatches). No shared files changed. No full-suite claim.
