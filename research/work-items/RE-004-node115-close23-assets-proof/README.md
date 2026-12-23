# RE-004 #3908 wire asset decoder placement on Linux x86-64 node #115

Base f9da05f51bbdb6ffc24375b003743eac78660f8a, worker close23-assets.
Static input artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The [batch 19 comparison](../RE-004-i3908-b19-wire-asset-and-scaled-product/README.md)
left call and data placements open. For its registered resolve::asset at
[0x46aac00,0x46aae2e), 532/558 unlinked bytes agree. All 26 differences
are explained by seven independently placed fields covering 28 bytes.
The verifier compares the other 530 bytes literally and each signed field
against S + A - P, using the GOT slot for GOTPCREL. No bytes are patched,
copied from target operands into the specimen or ignored. This is a
placement-qualified upgrade candidate for node115-fp-i3908-b19-assets-46aac00.
Keep the original unlinked comparison. No new window or gate credit.

## Observations and interpretation

* The action-dispatch consumer at 0x50d6ae3 reaches the entry via RELATIVE
  slot 0x64e5b38 and checks 0x1a2 then the tag at result +8. The decoder
  writes 0x1a2. Its 125 instructions span the FDE and all 18 direct branch
  destinations are instruction starts inside it.
* Two info callers at 0x2c6fa52 and 0x2c6fe02 call the same function then
  test AL bit zero. Its 100000000 split and the
  [pair analysis](../RE-004-spot-pair-115/README.md) support the spot_of
  binding. That function's 0xfc cleanup at 0x46aa715 identifies the local
  error drop. The dex-registry peer at 0x2753a92 computes row stride 0x510,
  stores 0x156 and calls a different 842-byte drop at 0x2753aa9. The same
  row stride and tag occur in the decoder. The local section symbol serves
  two sites and the external LLVM copy serves the dex path. This mapping
  is an inference tested by the displacement equations and a swap control.
* The [reverse conversion](../RE-004-node115-m-assets-a/README.md) shifts
  by five, reads the first token, adds 0x48 to reach outcomes and compares
  the returned side with two. Its call at 0x46aae72 supplies the side slot.
  Its bounds path at 0x46ab02e supplies both the Location address and
  panic slot. The pair lookup independently calls through that panic slot.
  The object Location's absolute relocation and target RELATIVE resolve
  to l1/src/spot_meta.rs at 590:25 with identical length, line and column.
* The object .rela.eh_frame PC32 entry identifies this function's FDE.
  Its 24-byte zR CIE matches literally. The 64-byte FDE matches across
  56 literal bytes and separate CIE-distance and initial-PC equations.
  Peer checks validate indexed starts and lengths against the actual
  FDE headers and decode their full spans. Only the decoder has a full
  unwind comparison here.

## Remaining scope at the base revision

The mapped packet includes this source-cited spot metadata body and the
caller-backed identity packet rates it proved. Joining each inventory's
start **and end** to catalogue windows across components gives 463 assets,
8 other and 40 unaligned (115802 bytes) among 511 mapped rows. Among
392 proved identity rows the split is 353 assets, 22 other and 17 unaligned
(135559 bytes). These overlapping sets cannot be added. The 15 supplied
bracket leads have no aligned catalogue starts and proximity alone leaves
ownership uncertain. The seed catalogue has no inferred addresses.

The 900 implementation comparisons exclude 37 dependency rows. Of 859945
bytes, 804476 agree raw. 125 windows agree raw and 899 qualify with
relocations. The 0x366c160 price check differs outside relocations at
offsets 103 and 107. Pair lookup 0x46aa570 remains 465/483 and reverse
conversion 0x46aae30 remains 508/526. Their independent call sites are
usable even with those extent differences. Batch 19 uses boundary models
including spot_of. Callee source identity, transitive calls, other data,
unwind and final link layout remain open. No exhaustive denominator,
captured execution, integrated node equivalence or change to 3/4 gates.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3, Capstone 5.0.7, pyelftools 0.32,
rustc 1.95.0. From root with the existing FDE index, run

```sh
set -e
P=research/work-items/RE-004-node115-close23-assets-proof
python3 "$P/verify.py" >work/c23-replay.log
cmp "$P/offline.log" work/c23-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier builds the unchanged batch 19 harness with CARGO_BUILD_JOBS=2,
CARGO_TARGET_DIR under work/c23build and RUSTFLAGS="-C save-temps" using
`cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked`.
make doctor passed. Before changes make verify authenticated 39 imports
and pinned repositories then failed with Packet file digest mismatch
for src/node115-agent-erase-state/nonce.rs. Full suite deferred to integration.

Proof of change: verify.py checks the saved body against fresh post-ThinLTO
STT_FUNC bytes, reads ELF types 4 (PLT32), 9 (GOTPCREL) and 2 (PC32),
and tests the independent destinations above. Twelve negative controls
corrupt seven fields, the row shift, drop placement, and three unwind fields
in memory. All are rejected.

Runtime logs: [offline.log](offline.log) contains the object hex, relocations,
helper addresses, frame comparison and controls. MANIFEST.sha256 covers
the verifier, this report and the offline output.
