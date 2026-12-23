# RE-009 · #11359 · Four complete compact Exchange roots

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result and limits

For each of four synthetic 0x42c8-byte materialized Exchange images
the Rust reader compares all 16 Locus children, all 59 Exchange slots
and the complete root with an independent offline projection. Each
child and slot comparison covers its complete encoded reduction node
and its digest. The two populated cases also remove the second queue
allocation. The Rust reader must then report exactly slot 41 missing
and decline to produce a root.

The [reader index](slots.tsv) joins the compact offsets, descriptors,
constructors, visitors, sealed-image outputs and source hashes at
`28dee5a90496d91b28bd1afc44da3b858ec5e110`. The reader column gives
the module that produces the slot or child. Helpers in other modules
are also involved. All 75 rows have a positive comparison in these
images. This result does not cover arbitrary populated state, the
native persisted file decoder, certificate validation or a subsequent
block transition. No chain or captured executable was used.

## Inputs

* Cold uses a zero-filled image with height 41 at +0x28. The unsealed
  headers are evaluated by the existing [HyperEVM replay](../RE-009-i11359-compact-hyper-evm/README.md).
* Sealed changes only three words in slot 31. The first header has a
  cached zero hash. The two optional headers are absent.
* Forward adds all 92 logical actions to the sealed image, in order,
  with the three slot 41 maps stored in wrapping rings.
* Reverse uses the opposite queue order and stores the three maps as
  trees. The [delayed-action comparison](../RE-009-node115-delayed-all-actions/README.md)
  also checks each order independently under all eight map layouts.

## How to replay

Run `python3 -B research/work-items/RE-009-node115-complete-compact-roots/replay.py`
then `cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_compact_roots`.
See [offline.log](offline.log) for Linux results. The interpreter
reads the authenticated ELF as data. The compact slot table comes
from 0x4e34ce0 and 0x54423c0. The ordinary slot visitors receive a
fresh collector. At slot 0, 0x3d2a000 hands 16 singleton source slices
to 0x3ddbda0. The replay records the handoff, checks every source
pointer and visits the corresponding descriptor separately in order.
It relies on the [Locus worker correspondence](../RE-009-node115-locus-root-worker-order/README.md)
and makes no scheduling claim.

The existing offline collector supplies allocation, copy, free and
platform hooks. Empty copies read no bytes. The synthetic heap extends
to 16 MiB during the joint replay. The 662 FDE hashes in the oracle
cover reached function entries in the general interpreter, including
the two populated queue cases. The dedicated slot 31 interpreter
records its own scope in the HyperEVM packet. Neither count measures
function equivalence. The final encoding and fold use the independent
Python reference from the tracker packets. No Rust result is used
to generate expected bytes.
