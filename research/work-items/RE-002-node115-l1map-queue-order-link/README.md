# RE-002 · VecDeque insertion from ordered growth slots

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation utilities, Rust alloc. The baseline is `de9fee494`.

The [L1Map pairs](../RE-001-node115-l1map-pairs/README.md) build
provides the 271-byte Rust 1.95.0 insert_mut specialization. The
same complete ThinLTO section and six compiler relocations account
for 14 FDEs. Five are existing registry rows from #8298. The
other nine have no row in the baseline. No new application source
identity or entry dispatch result follows from their code shape.

| Comparison | FDEs | Before | Linked | Masked |
| --- | ---: | ---: | ---: | ---: |
| Existing helpers | 5 | 1,248 | 1,355 | 0 |
| Additional helpers | 9 | 2,241 | 2,439 | 0 |
| Combined | 14 | 3,489 | 3,794 | 0 |

## Reference placement

The [report](linked-comparison.json) retains 35 disjoint FDE
witnesses, their hashes and decoded calls. No measured displacement
serves as a placement input. The source contains two calls to the
same local wrap_copy section. Separate insertions at `0x24b9e30`,
`0x454cf00` and `0x57e9f40` identify that region's local copy, bounds
message and panic Location plus a common panic_fmt slot. Verify both
calls, the full 627-byte wrap_copy body including nine memmove slots,
the compiler literal, and the complete relocated file, line 2431 and
column 9. The remaining growth call uses a different GOT slot for
each specialization in the first region.

* Capstone 5.0.7 checks the full disjoint instruction streams. For
  each of twelve local intervals a caller on each side references a
  GOT slot. The gaps fit the intervening FDEs at eight bytes per
  fresh slot. Four intervening callers in the second region visibly
  reuse earlier slots and consume no new entry. Predict 13 growth
  calls by increasing order inside these bounded intervals. Some
  intervening FDEs use other layouts and receive no credit.
* In the third region seven separate 271-byte siblings reference
  seven distinct members of the eight-slot group established above
  in the first region. Assuming the eight layouts recur once each,
  assign the sole remaining slot to `0x57ee9e0`. This is a local
  inference. There is no general one-to-one rule for GOT aliases.
* Validate the .rela.dyn targets as 152-byte FDEs with the same
  source growth layout in the collection census. The previously
  observed growth bodies and all sibling callers remain outside
  the denominator. The other 43 new #8298 helpers are outside
  the measured set, including the disjoint `0x57e9f40` witness.

Build all [linked bytes](linked-code.bin) from the one
[compiler section](source-code.bin) and predicted bindings before
comparing each FDE. Each of PC32, PLT32 and GOTPCREL accounts for
28 fields. All 84 single-reference perturbations by eight bytes
fail with 85 differences in total. Every one-byte shift fails.
Check the full CIE and CFI programs using the parent replay. These
comparisons cover the specified helpers only.

## Offline checks

```sh
p=research/work-items/RE-002-node115-l1map-queue-order-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved ThinLTO object sets reproduced the same three files with
`--objects`. The replay reads the probe objects directly. An exploratory
attempt to load the larger dispatch index failed because the second
set only retained the ThinLTO probe objects. The dispatch object
is irrelevant to the measured alloc functions. A separate audit
reconstructed every source relocation from the report and checked
all section hashes. No captured binary was executed.
