# RE-002 · Earlier BTree entry helpers and recursive users

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These 19 Rust alloc entries already had catalogue IDs before #8298.
At `80dccff13` each still retained masked compiler fields. The
[entry replay](rebuild.py) rechecks the Rust 1.95.0 parent compiler
sections against [L1Map pairs](../RE-001-node115-l1map-pairs/README.md).
Their unlinked sections also reproduce the earlier registry source
hashes. The 19 complete FDEs advance from 5,415 equal bytes to 5,973
without a mask.

## Placement evidence

* Exclude all nineteen measured FDEs and all 48 parent additions from
  the disjoint call census. Thirty-four other tree entries agree on
  shared helpers and the assertion message and Location within each
  region. Verify payloads and RELATIVE path pointers. The first
  exploratory run lacked a panic_in_cleanup witness in that pool.
  Resolve it through the separate sysroot anchor table.
* Read insert_recursing definitions by compiler symbol. Screen helper
  FDEs up to 16 MiB before the caller using only the compiler's own
  relocation geometry. This screening step masks the four-byte helper
  operands. The selected recursive body is then checked at every byte.
  No helper receives new coverage here.
* For each measured entry exactly one eligible layout has no outside
  direct call or jump in the disjoint FDE census. Capstone 5.0.7 checks
  prospective sites against their entire instruction streams. Predict
  that destination. The 19 entries reference 18 distinct recursive
  functions. This ownership hypothesis is local to the observed
  layouts and direct callers.
* The two 307-byte entries at `0x370a7b0` and `0x370c150` have identical
  unlinked bytes and agree on every field except the first symbol.
  The 3,635-byte definition named for `0x370c150` in the parent build
  has no local match. The other alias supplies a 3,350-byte recursive
  section. Both use the same unique destination. Keep both compiler
  names in the [report](linked-comparison.json). The earlier negative
  for the original alias remains valid.
* Recheck the complete recursive helper with allocator, memory and
  sysroot bindings and the assertion data around its node.rs Location.
  For five entries the disjoint recursive code has repeated calls to
  one 139-byte cleanup. Use this cleanup for the first drop. Where a
  local equivalent exists, require a separate 1,337-byte caller to
  identify the second drop. These two local selections distinguish
  otherwise equivalent cleanup functions. In the remaining cases use
  the shared cleanup for both calls.

## Raw checks

Build every [linked section](linked-code.bin) from [compiler bytes](source-code.bin)
before comparing any measured FDE. Apply 68 GOTPCREL, 38 PC32 and 35
PLT32 fields. All 141 individual displacements perturbed by eight
fail in 145 bytes combined. All 17 alternate helper placements fail
in 48 bytes combined. One-byte shifts also fail. Verify CIE and CFI
programs plus 268 bytes of LSDA.

```sh
p=research/work-items/RE-002-node115-l1map-recursion-users-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two sets of saved ThinLTO objects reproduced all three outputs with
`--objects`. An independent reconstruction checked the 19 registry
IDs, source hashes, target hashes and witness disjointness. The two
focused collection tests passed. These observations do not establish
every compiler alias, source type or other BTree call. No captured
binary was executed.
