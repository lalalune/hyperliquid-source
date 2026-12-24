# RE-007 #3916 — signed position predicate for two order ID slices, node #115

Worker nested-risk-075. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 35e1f98ed210f6f29a098700b47c42a10d8479a0. Single registration candidate
for coordinator review at the orderbook/risk boundary, [0x2427bc0, 0x2427ce9).
No overlapping byte-coverage window at that revision. No membership or gate edits.

## What changed

The MIT [order lookup harness](../RE-006-node115-user-order-lookup/README.md)
reported 37 differences outside relocation fields for this predicate. This
packet adapts its order layout and split in lib.rs. It passes the asset, state,
copied user and side into position_side and returns the signed size and side
together. That keeps the sign test in the predicate. An intermediate boolean
helper gave 297 bytes but used setle/jne instead of setg/je (+d8,+e0).
The final build matches **278/297 raw and 277/277 outside relocations**.
The one raw-equal field byte is +5c. No displacement was filled in.

The assigned src/node115-risk-position-readers/opaque is an empty build
dependency. It contributes no reader implementation. The packet imports the
parent main.rs directly and calls its user_szi. The locked Cargo files use
local vendored dependencies. probe.rs retains the iterator for compilation
only. Neither the driver nor the outer split function is a production claim.

## Observed paths and interpretation

The FDE at 0x2346ea0 has two reachable calls at 0x2346efb and 0x2346f3f
to this predicate. The verifier follows direct branches from each function
entry, treats calls as returning and checks the predicate's entire FDE.
This is a static reachability check, without exceptional edges or path solving.

* The ID lookup handles zero and one entry directly. Longer maps multiply
  and rotate the ID by 20 bits before calling 0x26f5c10. An absent key,
  a slab index outside the vector, or tag 2 skips both outputs. An invalid
  map-internal result reaches bounds panic instead.
* The slab stride is 0x110. After loading the asset, the predicate copies
  16+4 user bytes, reads side at +0xd2 and calls through slot 0x64e4e80
  at 0x2427c8e. The ELF relative addend selects 0x44895f0 specifically
  among the two [signed readers](../RE-007-node115-position-queries/README.md).
* test rax,rax / setg al preserves the zero flag for the first branch.
  Zero appends the ID. For nonzero size the xor with side sets flags
  preserved by mov al,1. Equality returns true. Mismatch appends the ID
  and returns false. Append grows the vector only when length equals capacity.
  Thus side 1 keeps positive positions and side 0 keeps negative positions.
  Interpreting this as partitioning reducing orders follows the
  [queue analysis](../RE-010-node115-exchange-perp-reduce-queue/README.md).
  The side names, surrounding business rules and unread layout are inferred.

## Evidence and limits

verify.py reads the real .eh_frame records via .eh_frame_hdr and reads
post-ThinLTO object RELA entries. offline.log gives compiler hex, all raw
differences and symbol fragments with offsets, types and addends. Only the
five four-byte fields are excluded. Type 4 is PLT32, 9 GOTPCREL and 2 PC32.
Target GOT destinations come from .rela.dyn. Helper counts compare linked
probe and target bytes at equal offsets up to the shorter length, without
normalization. The catalogue already identifies these four helper FDEs.

The linked reader is 326 versus 253 bytes and retains the parent's placeholder
account lookup. The bounds location points to indexmap/src/map.rs at 762:26
in the target versus 716:26 here. No data equality, helper reconstruction,
link placement, unwind byte equality, runtime equivalence or whole-node
coverage is claimed. The original reader and other caller windows stay separate.

## Offline replay from repository root

Run make doctor and make verify for prerequisites. The verifier uses
cargo +1.95.0 build --quiet --offline --locked --release -j2 with
RUSTFLAGS="-C save-temps" in a fresh directory under work/. It never runs
either executable. Negative tests corrupt the compiler comparison input's
signed condition and substitute the growth symbol for the reader relocation.
Both must fail for their named reason.

    p=research/work-items/RE-007-node115-nested-risk-075-proof
    python3 "$p/verify.py" >work/075-replay.log
    diff -u "$p/offline.log" work/075-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
