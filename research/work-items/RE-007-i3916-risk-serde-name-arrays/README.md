# RE-007 #3916: serde name arrays (FIELDS / VARIANTS) owned by risk code, as data windows

- Component: `risk`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 32 arrays of `(pointer, length)` pairs in `.data.rel.ro` (115 names) are referenced by risk code and by no
  other untagged first-party code. They hold 11 distinct lists: `[Spot, Mark, ExternalPerp]`, `[Cross, Isolated]`,
  `[C, Cross, I, Isolated]`, `[normal, noCross, strictIsolated]`, `[Oracle, ReferenceOracle]`, `[proxy, setOracle]`,
  `[e, a, d]`, `[d, v, l, a]`, `[m, n, r, k, c]`, `[d, D, r, w, e, b, m, a, A]` (three copies each) and
  `[usdtUsdcPx, nativePx]` (two). A rustc 1.95.0 probe emits each list as one `.data.rel.ro` input section, and all
  32 #115 arrays are raw-equal to the probe array with the same names. They were registered as 32 data windows
  (1,840 B, 115 relocation words) in [fp-risk-serde-name-arrays.json](../../data-windows/fp-risk-serde-name-arrays.json).
- No code window and no gate changes. 15 remain registered after the correction below; the scan skips any array that overlaps a
  registered data window.

## Method

[names.py](names.py) is the script of
[RE-009-node115-abci-serde-name-arrays](../RE-009-node115-abci-serde-name-arrays/README.md) with the owner changed
to `risk` and the abci function inventory removed (the extent rule, probe build, object reader, verifier and shard
writer are the same):

- An array is kept when every referencing function (RE-001-node115-fde-component-ownership reference graph) is a
  registered code window, and the referencing functions without a `dependency` tag are all `risk`. Dependency-tagged
  referrers (serde generic code monomorphised for the risk type) are allowed. 135 referencing functions in all;
  the numbers are in [offline.log](offline.log).
- The array length is the largest element count that every referencing function passes next to the `lea` and that
  fits the run of name pairs (the RE-006 extent rule).

## Limits

- The names and their addresses were read from #115, and the relocation addends are #115 `.rela.dyn` values.
  Equality confirms the layout (pointer, length pairs) and the names; it does not name the Rust type of each list.
  The name texts sit in merged `.rodata` and are not registered here.
- 950 other candidate arrays referenced by some function were skipped because a referencing function is not an
  untagged risk window (unregistered or another component); they are not claimed here.
- If the referencing windows move to another component, these windows should move with them.

## Reproduce

```sh
P=research/work-items/RE-007-i3916-risk-serde-name-arrays
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/names.py --verify
python3 tools/run_tests.py --only tests/test_risk_serde_name_arrays_3916_115.py
```

`--scan` rewrites `target.json` from the live registry, `--build DIR` and `--objects DIR` rebuild the probe
(rustc 1.95.0), `--register` writes the shard. `offline.log` holds the output of every step.

## Correction, 2026-12-23: 17 extents were already registered

Observation: `node115-vaults-relro-*` windows from `RE-001-i3925-vaults-relro` (commit 14305685f3, landed 15 minutes
before this packet's commit 94210e0174) already covered 17 of the 32 objects. This packet had scanned main before
they landed, so both packets credited the same bytes. `--register` now skips every record whose extent overlaps a data
window in another shard and prints it (see offline.log). This packet registers 15 data windows (624 B). The 32 records
in records.json still verify raw-equal; only the duplicate registrations are removed (main withdrew them in f188e18675; this script now reproduces that shard byte for byte).

Unknown, owner: the vaults packet tags 11 of the 17 as `foundation`/`vendored-crates`, after their current readers, which
are serde_json `VariantAccess` and generic deserializer instances (for example 0x1df0a50 and 0x3f7cef0). The arrays are the
FIELDS/VARIANTS constants of first-party risk types (`[Oracle, ReferenceOracle]`, `[normal, noCross, strictIsolated]`,
`[e, a, d]`, `[d, v, l, a]`). This packet does not change that tag.

