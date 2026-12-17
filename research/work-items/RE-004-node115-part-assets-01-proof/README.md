# RE-004 #3908 · PDI range consumer on node #115

Assets, part-assets-01. Base ca525dd2bdd1548890075e17cafe9bb93f36adc2.
Linux AMD64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust and static offline comparison.

## Question and scope

Does the consumer reuse the producer's base when a local index reaches
10,000? The selected path recomputes the row from the full word. For
base 1 and index 10,000 the ID is 20,000. Two rows select a diagnostic
edge, three rows admit row 2 and search for 20,000, including at internal
nodes. Reachability of such a large range in real state remains open.

The dependency-free no_std library covers scalar preparation (lib.rs,
0x41c57f0, already represented in byte coverage) and checked ID generation
(pdi_range.rs, 0x22b3160). The latter skips consumer selection. The earlier
RE-004-node115-whole-assets-proof traces the handoff. This adds the first
lookup in 0x2bee760. Neither producer nor consumer had an entry by start
in the checked byte catalogue or seed candidates. No registration or
compiler identity claimed.

The new src/node115-quantity-preparation/pdi_lookup.rs is a separate
no_std rlib depending on the existing library for MULTIPLIER. The driver
uses its real PdiRange::get. An initial mod export caused make verify to
reject the lib.rs digest in RE-004-node115-pdi-range. Both original units
are pinned by other packets, so the export was removed. The verifier builds
the new unit directly. Cargo alone runs only the original tests.

## Observations

The verifier authenticates the ELF, parses .eh_frame via the existing
Image reader and decodes all three extents with Capstone. It checks local
direct jump alignment and three direct calls. See offline.log for raw
bytes, FDE hashes, exact counts and selected ELF virtual addresses.

* 0x2913ee4 calls 0x22b3160 with start zero. The multiply, carry checks
  and indexed store precede the vector return. The caller loads each
  qword into RSI and calls 0x2bee760 at 0x2913f35.
* The high half of unsigned RSI times 0x346dc5d63886594b shifted right
  11 yields floor(RSI / 10000). Indeed 10000 times the multiplier is
  2^75 + 432. The excess for any u64 is less than 432/(2048*10000),
  below the smallest positive gap 1/10000 to the next quotient.
  JAE against [RDI+0x7d0] selects 0x2beebd5. Otherwise the array at
  +0x7c8 uses stride 0x510. The original word survives in R12.
* After 0x44e0810, a null row+0x4c8 pointer branches to 0x2bee834.
  Otherwise +0x4d0 supplies the descent counter. A u16 count at node+0x62
  controls keys starting at +8. CMP/SETA/SBB produces 1 for greater,
  0 for equal and 255 for less. Only 1 continues. Equality jumps to
  0x2beea93. On exhaustion or less, subtracting one from the counter
  selects 0x2beeac1 on borrow or the indexed child load at 0x2bee82d.

## Inferences and limits

Row, root, height and hit are interpretations of offsets and branches.
Sorted live keys are assumed for Rust partition_point. Synthetic records
include unsigned extremes and empty roots. The static interpreter enters
the final admitted producer iteration with previous stores assumed, skips
the vector epilogue and caller setup, then interprets the load and call.
It anchors the chosen row in synthetic memory using modular address
arithmetic, stubs 0x44e0810 as returning without memory effects and stops
at the five branch destinations. No allocator, pointer validity, later
walk, second search, state changes, panic or original execution is proved.
No full function or gate credit.

## Evidence

Change types: non-ui

Test results: Run from the checkout root with Python 3, Capstone 5.0.7
and Rust 1.95.0 on Linux x86-64.

```sh
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-quantity-preparation/Cargo.toml --target-dir work/assets01-target
p=research/work-items/RE-004-node115-part-assets-01-proof
python3 "$p/verify.py" > work/assets01-replay
cmp "$p/offline.log" work/assets01-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 8 original and 2 new tests pass. All 1,012 compiled
comparisons match. Changing JAE to JA admits equality. Changing SETA to
SETB falsely selects slot 0 instead of 1. Both corruptions affect only
in-memory instruction copies and must diverge.

Runtime logs: [offline.log](offline.log) records the static comparison.
