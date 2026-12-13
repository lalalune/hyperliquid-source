# RE-010 · HIP-3 setPerpAnnotation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

When can a caller replace an annotation, and which fields survive?
See `src/exchange/src/{annotation,halt,orchestrator,lib}.rs` and
`src/exchange/tests/stake_gate.rs`. The method is a Rust boundary within
the shared dispatcher, with a caller supplied by the outer wrapper.

## Action and state

The wire writer at 0x28c5160 selects 0x28c575a via 0x5fbecc[15].
It references setPerpAnnotation and the five wire keys. In the action,
displayName starts at +8, coin at +32, category at +56, description
at +80 and keywords at +104. The replay checks the references and field
offsets against the binary. See the [wire packet](../RE-005-node115-perp-wire/).

The three signed-offset tables in 0x2c47660..0x2c4d2e9 select the following
paths for byte 15.

| Table | Target | Operation |
| --- | --- | --- |
| 0x60a7a8 | 0x2c478be | Use +32 for the name passed to 0x2c66560 |
| 0x60a800 | 0x2c4831d | Set CL to 20, then enter the common permission check |
| 0x60a848 | 0x2c48e18 | Resolve the asset, validate the payload and access its annotation |

[Halt and resume](../RE-010-node115-exchange-halt/) share the first
lookup and caller checks. The 100-byte limit precedes DEX prefix lookup
and full-name comparison. A disabled HIP-3 row returns 0x178. Main or a
caller outside both the deployer and selector-20 set gets 0xf4.
The dispatcher validates the same coin again at 0x2c485e7. Rust assumes
a stable registry across those lookups. After admission, 0x2c48e97 checks
name length again. Slot 0x64e7c60 resolves to 0x446aef0 for DEX lookup
and 0x64e69b8 to 0x421a8b0 for the global asset. No stake check intervenes.

At 0x2c4b22e the call through 0x64e7c70 enters 0x3be2390. The first
invalid length gives 0x158. String lengths count bytes.

| Field | Accepted | Evidence |
| --- | --- | --- |
| category | 0..15 | 0x3be23e3 |
| description | 0..400 | 0x3be23f7 |
| displayName | absent or 0..9 | 0x3be2524 |
| keywords | 0..2 elements | 0x3be25d0 |
| each keyword | 0..10 | 0x3d5c180 → 0x3d5ccf0 → 0x3d3ae00, tests at 0x3d3ae37 and 0x3d3aecf |

On success the 112-byte payload after the result discriminant holds
category, description, keywords and optional display at +0, +24, +48
and +72. The high-bit sentinel distinguishes absent from present empty
display. The three words at +96 come from the current clock at owner+0x60.

0x2c4b6e6 calls 0x42017d0 via 0x64e6b10. The global index divided by
10,000 selects a 0x200-byte row under owner+0x3ac8. Its +0x1e0 map uses
the global index as key. Rust associates this parallel store with the
registered clearinghouse in the same slot. The 0x510-byte registry row
holds the market metadata and permission state.

0x2db8650 finds the entry. For an existing key, 0x2425280 obtains
the record and 0x2c4b727 calls 0x3be11d0 via 0x64e7c78. It adds the
double at 0x459ac0 (86,400 seconds) to the stored time with 0x15ed960,
0x162a9a0 and 0x16290d0. The comparison at 0x3be12dd..0x3be131c admits
equality. Earlier times give 0xf0 with the 44 bytes at 0x60e3aa,
`can only change perp annotation once per day`. A fresh key skips this
check. At 0x2c4b808, 0x2421010 inserts via 0x24bd3b0 or replaces and
releases old contents through 0x2437680.

## Offline replay

From the root with the locked dependencies cached and Rust 1.95.0 available, run

```sh
python3 -B research/work-items/RE-010-node115-exchange-annotation/verify.py
(cd research/work-items/RE-010-node115-exchange-annotation && sha256sum -c MANIFEST.sha256)
```

[Records](records.json) pin 28 FDEs including the static writer, instruction
visit counts, stream hashes and the first divergence for each mutation.
The verifier decodes the dispatcher from entry to return using the halt
packet's offline contracts and checks synthetic allocation ownership.
Only [rebuilt Rust](compare.rs) runs as a program. It compares status,
owned error text, every map key and value, time and optional fields.
Raw streams regenerate under `work/exchange115/annotation/`.

- 405 cases at three ring heads gave 1,215 comparisons with no differences.
  They include both keyword positions, UTF-8 byte limits, empty fields,
  permission/key mismatches, disabled states, midnight, year boundaries,
  leap nanoseconds and the calendar upper bound.
- 108 inserts and 198 replacements succeeded. The other results were
  147 daily refusals, 222 length failures, 132 permission failures,
  96 unknown coins, 96 unknown DEXes and 216 disabled refusals.
- All 13 single-byte corruptions changed observed results. Lowering only
  the first category threshold at 0x3be23e6 leaves the second test at
  0x3be24d9 unchanged. The resulting path also retains the description
  allocation. The verifier checks that specific extra allocation on this
  corrupted input. All unmodified paths balance ownership.

The [validation log](validation.txt) also records the halt regression
after sharing the permission check. Exclusions include outer identity
selection, unused error payload bytes, collection growth and tree conversion,
allocation failure, general unwinding and compiled-byte equivalence.
