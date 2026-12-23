# RE-007 #3916: 30 serde invalid-length &str constants of risk readers as data windows

- Component: `risk` (issue 3916). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 30 16-byte `&str` objects in `.data.rel.ro` hold a serde length message for one of 10 types
  (MarginTableSerde 5, Leverage::Isolated 5, OracleSnapshot 4, OraclePx 3, RawMarginTable 3, MaxLeverage 3,
  FundingTracker 2, MarginTierSerde 2, RawMarginTier 2, ReferenceOracleConfigs 1) and are referenced only by
  functions that are registered `risk` code windows without a dependency tag (45 functions; 15 objects have one
  referencing function, 15 two). A rustc 1.95.0 probe emits one 16-byte constant for each of the 10 distinct texts,
  and all 30 #115 objects are raw-equal to the probe constant with the same text. They were registered as 30 data
  windows (480 B, 30 relocation words) in `research/data-windows/fp-risk-expected-strs.json`. No code window and no
  gate changes. 22 remain registered after the correction below; `--scan` skips any object a registered data window covers (0 here).

## What these objects are

The `visit_seq` of a derived `Deserialize` calls `Error::invalid_length(i, &"struct T with N elements")`; the
second argument is a `&dyn Expected` whose data pointer addresses a promoted `&str`: a pointer to the text and its
length. Observation: each of the 30 is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend is
the text in `.rodata`, then the length; no other dynamic relocation falls inside it. The probe
(`probe-src/src/lib.rs`) returns a reference to the text from one function per text; rustc emits each constant as its
own 16-byte `.data.rel.ro` input section with one `R_X86_64_64` to the text.

## Owner rule, and what it does not show

- The owner is read from the registry, not from the text: `strs.py --scan` takes every `&str` object of
  `.data.rel.ro` that some function refers to (the reference graph of RE-001-node115-fde-component-ownership), keeps
  those whose text matches `struct|tuple struct|struct variant|tuple variant <T> with <N> element(s)`, and keeps only
  those whose referencing functions are all registered `risk` code windows with no dependency tag (`functions` and
  `function_windows` in `target.json`). Objects with any referencing function that is unregistered, tagged as a
  dependency or registered to another component are left out (for example the Oracle, Clearinghouse and
  SpotClearinghouse messages, whose readers are not all registered risk windows yet).
- All 10 type names are `component:risk` in RE-001-node115-function-owners/type-owners.tsv. If the referencing
  windows move to another component, these windows should move with them.
- Limit: the texts and their addresses were read from #115 and the relocation addends are #115 `.rela.dyn` values.
  Equality confirms the object layout (pointer word, length) and the text; the texts sit in merged `.rodata` and
  are not registered here.
- Method and script are those of [RE-001-i3914-l1-shared-expected-strs](../RE-001-i3914-l1-shared-expected-strs/README.md)
  (component, probe crate name and shard changed; `--scan` also skips extents a registered data window covers).

## Reproduce

```sh
P=research/work-items/RE-007-i3916-risk-expected-strs
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/strs.py --verify
python3 tools/run_tests.py --only tests/test_risk_expected_strs_3916_115.py
```

`--scan` rewrites `target.json` from the live registry, `--build DIR` and `--objects DIR` rebuild the probe
(rustc 1.95.0), `--register` writes the shard. `offline.log` holds the output of every step.

## Correction, 2026-12-23: 8 extents were already registered

Observation: `node115-vaults-relro-*` windows from `RE-001-i3925-vaults-relro` (commit 14305685f3, landed 15 minutes
before this packet's commit 94210e0174) already covered 8 of the 30 objects. This packet had scanned main before
they landed, so both packets credited the same bytes. `--register` now skips every record whose extent overlaps a data
window in another shard and prints it (see offline.log). This packet registers 22 data windows (352 B). The 30 records
in records.json still verify raw-equal; only the duplicate registrations are removed (main withdrew them in f188e18675; this script now reproduces that shard byte for byte).

## Addition, 2026-12-23: 2 more objects

A rerun of `--scan` after more readers were registered found two further objects referenced only by risk code windows:
0x64645c0 (`struct UserStates with 6 elements`, readers 0x2fc7210 and 0x32daf90) and 0x647d6d8 (`struct SpotClearinghouse
with 14 elements`, reader 0x406a900). They were added to target.json (the scan output omits objects that are already
registered, including this packet's own, so they were merged into the earlier list rather than replacing it). The probe now
has 12 constants for 32 records; all 32 verify raw-equal, and `--register` writes 24 data windows (384 B, +2 windows,
+32 B new). The other 8 remain registered by the vaults relro packet. Commands and output are at the end of offline.log.
