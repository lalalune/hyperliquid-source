# RE-006 #3915 · part-orderbook-11 · reserve cap rejection writes

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Scope is the
element-builder unit under src/node115-priority-three. The root three-byte
projection and sibling crates for ring append, slab insert return, scaling,
element staging and four cursor/set searches have separate manifests and no
dependency edges into this unit. This no_std unit uses core and alloc.
The [upsert packet](../RE-010-node115-bole-reserve-upsert/README.md)
provided the patch field names and coordinates. Its caps.tsv records only
ok or 340. The old boolean API therefore lost a difference in result stores.

## Observations

The three callers each branch on four unsigned cap comparisons. The first
caller loads 0xccccccccccccccc, decrements, then uses SETA and masks with
the low tag bit. Its staging stores at 0x28d7c7d put R12 in patch +0x30,
R13 at +0x40, then stack values +0x3a8 and +0x238 at +0x50 and +0x60.
The gate visits those patch value offsets in order +0x40, +0x30, +0x60,
+0x50. Failure at the second comparison alone reaches 0x28d78e6 and
writes 1 to the second qword at 0x28d78fd. All other failures share
0x28d78b8. Both blocks write 0x154 at +0 and zero +2 through +7 before
joining at 0x28d7994. No second-word value is inferred on the short path.

| Caller FDE start | Gate | Upsert call | Cleanup join |
|---|---|---|---|
| 0x28cd7a0 | 0x28d789c | 0x28d7d04 | 0x28d7994 |
| 0x538cd30 | 0x539693e | 0x5396dac | 0x5396a36 |
| 0x5397b50 | 0x53a175e | 0x53a1bcc | 0x53a1856 |

The verifier checks readelf FDE extents including the validator and upsert,
decodes the three full caller ranges with Capstone x86-64, checks the local
branch targets, successful fallthrough corridor and staging operands, and
resolves the three indirect calls via RELATIVE slot 0x64e6c08 to 0x36a1330.
The log includes the first gate and focused staging disassembly. The FDE
index agrees. Seed catalogue has no inferred seeds. No exact-start windows
for these five leads were found in byte-coverage.json.

## Interpretation and limits

On canonical Option inputs, aggregate supply beats aggregate borrow, which
beats either user cap. The two user failures have identical stores.
ReservePatch::check_caps preserves this distinction and CapRejection::write_prefix
applies the measured stores to an initialized buffer. A pass leaves the probe
buffer untouched at the boundary before conversion. The gate is separate
from upsert_reserve. We assume normal helper returns for the staging path
and use the prior patch layout. No inference about the meaning of the extra
word, downstream reads, complete handler output, ABI, malformed tags,
order matching or whole-function identity. No compiler windows to register,
no normalization, no gates changed. The directory assignment includes a
borrow-lend helper and does not establish book ownership.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on base. Doctor reports
analysis ready and exact rebuild unavailable. Run from repository root with
Python 3.11+, Capstone, pyelftools, binutils and Rust 1.95.0.

```sh
p=research/work-items/RE-006-node115-part-orderbook-11-proof
s=src/node115-priority-three/element-builder
python3 "$p/verify.py"
for mode in '' --release; do
  cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/o11target $mode
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: probe.rs links the actual optimized library. The verifier
compares the 16-byte sentinel buffer to static equations from decoded stores
for the Cartesian product of absent, zero, limit minus one, limit, 2^63
and u64::MAX across four caps. Per caller 81 pass, 891 short and 324 long
writes. All 3,888 agree. Mutating each long store immediate from 1 to 2
in a private copy changes 324 comparisons per caller. No target execution.

Runtime logs: [offline.log](offline.log) contains versions, base revision,
comparison output, counterexamples and debug/release test results.
