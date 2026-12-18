# RE-010 / #3919: Lower exchange closure calls into unresolved brackets

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit: `ba925dde027346ff699b752b407a77c707a5a9c2`.
All addresses are ELF virtual addresses. Slice: FDE starts below `0x3800000`.

## Result

Eleven lower closure functions call 14 bracketed functions without exact-range
registrations (32,406 bytes) at 22 direct E8 sites. This narrows the next
reconstruction targets; it does not establish ownership of those callees.
The 158 disjoint FDEs examined comprise:

| Cohort | Exact exchange registration | Other exact registration | No exact registration |
| --- | ---: | ---: | ---: |
| Closure: Location users and business functions | 22 / 16,766 B | 0 | 38 / 243,565 B |
| Earlier inventory's strictly bracketed leads | 0 | 7 / 3,392 B | 91 / 168,143 B |

Registrations are a historical snapshot, not revalidation of their comparisons.
Partial registrations do not qualify as exact ranges. Bracketing is not ownership;
no whole-component denominator, new comparison window, or acceptance gate is claimed.
The older owned inventory's mixed-component and shared-line uncertainties remain.

## Observations

`ranges.json` binds each full FDE digest, every cross-cohort direct call's bytes,
and the 74 RIP-relative LEAs to 39 exchange Location records. The verifier checks
Location source paths, lines and columns through ELF relative relocations and
validates extents against actual FDEs. It completely decodes these 158 ranges.

- Begin block `0x2bdf8f0` calls `0x23e4c80` (3,173 B) at `0x2be146f`.
- `0x2bf2ed0` calls `0x23fdb60`, `0x23e0ef0`, and `0x2c9ffe0`.
- The action-range bodies `0x2c3a010` and `0x2c3c2b0` each call a distinct
  small callee three times: `0x2c3cb80` (944 B) and `0x2c3cf30` (936 B).
  Registered token action `0x2c6bbf0` calls `0x2c3d2e0` (946 B) twice.
- Outcome deployment `0x2c59960` calls `0x2c5be90` (3,658 B) at `0x2c5b7d7`.
- End block `0x2c71250` calls `0x2c70fe0` (623 B) twice.

These are observed edges, not recovered semantic names. Only one of the 14
callees has a direct E8 back into the closure cohort. Indirect calls, external
callers and ownership remain unresolved. Next: compare the three 936–946-byte
action callees and establish their data/helper dependencies before authoring Rust.

## Evidence and replay

Change types: non-ui

Proof of change: New digest-bound lower-half call-site evidence, separate from
[the upper-half audit](../RE-010-i3919-exchange-upper-closure/README.md).
The verifier is adapted from that MIT repository packet. No imported evidence,
registry, source implementation, generated catalogue or progress gate is edited.

Test results: `verify.py` rejects all 22 redirects to alternative valid callee
FDEs without relying on the image/body digest. It also replays the existing
`0x239e390` two-period action-check probe in two clean Rust 1.95.0 offline,
locked builds, including all 273 byte flips, four renamed symbols and 14 pinned
call sites. That replay adds no comparison credit and does not close its helpers.
The probe's cargo test contains zero tests; the separate exchange crate tests
provide behavioral regression coverage, not new target equivalence.

Runtime logs: `offline.log` is static audit plus source-built probe output.
`checks.log` records repository checks and their limitations. Captured code was
not executed. Capstone 5.0.7 is required; the pinned Git snapshot must be available.

```sh
r=research/work-items/RE-010-i3919-exchange-lower-closure
python3 "$r/verify.py" | diff -u "$r/offline.log" -
(cd "$r" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml
python3 tools/run_tests.py --only tests/test_exchange_closure_115.py
```
