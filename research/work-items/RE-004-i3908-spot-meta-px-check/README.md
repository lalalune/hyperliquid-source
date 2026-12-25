# RE-004 #3908 · SpotMeta price check at 0x3c0f840

Component assets (found from the risk part list, #3916), Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One previously unregistered FDE [0x3c0f840, 0x3c0fb01), 705 bytes. The Rust rebuild
**matches outside relocation fields**: 645/645 bytes equal outside 15 four-byte
relocation fields, and every relocation destination is checked (649/705 raw).

## Replay

Run from the repository root with Rust 1.95.0, Python 3.12 and pyelftools 0.33.
The node is static input and is never executed.

```sh
p=research/work-items/RE-004-i3908-spot-meta-px-check
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_spot_meta_px_check_115.py
```

The first export added `--write`. The verifier builds [src/spot_meta.rs](src/spot_meta.rs)
twice in separate empty Cargo homes and target directories (lockfile, ThinLTO,
opt-level 3, overflow checks, 16 codegen units, jemalloc, CARGO_INCREMENTAL=0).
Two path remaps make the panic Locations read like the node: vendored indexmap
2.10.0 becomes `/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap`, and `src` becomes
`l1/src`. The function is line-pinned: the comment block before it only moves
the bounds check to line 590. [offline.log](offline.log) is the raw output of the
run: both bodies in hex, the relocation bindings and the negative controls.

## Evidence (observed)

- The FDE is reached only through GOT slot 0x64e6a90, from indirect calls at
  0x28956bd, 0x517b66d and 0x517c75d. Each caller passes the max slippage from
  its context at +0x4220 in xmm0 and checks the result against the Ok tag 0x1a2.
- The bounds check on the 32-byte universe entries uses core::panic::Location
  0x6476678 = `l1/src/spot_meta.rs:590:25`. That makes the code SpotMeta code, so the
  window is registered under assets (owner table: lead component:assets,
  inlined-location).
- Relocations: IndexMap::hash::<u64> 0x47172c0 (both maps call this one
  instance), IndexMapCore<u64, u64>::get_index_of 0x3ed2180,
  IndexMapCore<u64, Outcome>::get_index_of 0x3ed2280 (the same instance the
  outcome split plan 0x3c025e0 calls), two GOT calls of panic_bounds_check, six
  constant-pool loads whose bytes are compared (-1.0, 1.0, 100.0, the abs mask
  and the u64-to-f64 constants), the indexmap Location map.rs:762:26 and the
  spot_meta Location above.
- Eleven corruptions (opcode, target bytes, truncation, unplaced body, missing
  relocation, other callee, unbound GOT symbol, other constant, other Location
  line and file) are rejected.

## Inferred role

`check_px(&self, idx, _unused, max_slippage: f64, px: u64, ref_px: u64) -> Result<(), E>`:
the token key of `universe[idx]`; Err 0x195 when the key is in the BTreeSet<u64>
at +0x210. When the IndexMap<u64, u64> at +0x58 maps it to an id, Err 0x195 if
that id is not in the IndexMap<u64, Outcome> at +0xe8, Err 0x100 if
px > 99,999,000, else Ok. Otherwise r = px / ref_px - 1.0: Ok when
max > |r|, or when max < 1, r > 0 and 1 / (1 - max) - 1 >= r; else Err 0x63
carrying max * 100.0. The fourth argument (rcx) is never read. Names and the
meaning of the maps are inferred. The error enum is the shared 0x70-byte model
(Ok niche 0x1a2) with tags 0x63 and 0x100 added.

## Source shape that matters

The two labeled blocks are what make the node layout. One 0x195 store serves
all five closed-token paths, which takes the `'o` block that yields a bool.
The outcome Ok and the slippage Ok go to one shared Ok store, which takes
`break 'ok`. Early returns give 734 B (the 0x100 check becomes a cmov),
and a single-exit if/else gives 717 B (the 0x195 and 0x100 stores merge into
one phi store). The probe variants and their sizes are recorded in the risk-p02
notes; only the final source is evidence here.
