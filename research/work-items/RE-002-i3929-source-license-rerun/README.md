# RE-002 #3929 · Source and licence closure repeated on today's tree (delivery area 5)

- Component ID: release delivery area 5 (source and licence closure); ownership entries for abci and risk
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `2ba5a8c100dd95a78ab63f45b07cd883106049ec`
- Claim status: observation (audit result on the tree); repository fix
- Scope included and excluded: the checks of `RE-002-i3929-release-source-license-bom/audit.py --verify`. The bundled C sources
  (`RE-002-i3929-native-source-licenses`) and the standard library notices (`RE-002-i3929-std-notice-versions`) are not repeated here.
  This packet changes no binary claim and requests no gate.

## Question

#3929 lists area 5 as "holds for today's tree", to be repeated as areas 2 and 3 add code. Does the area 5 audit still pass on main?

## Result

No. On `2ba5a8c100` `audit.py --verify` and `tests/test_audit_i8595_source_license_bom_115.py` fail. The cause is two regressions
added after the last refresh (`3c97b53776`):

1. **Unowned source.** Three `src/` crates are in no component's `implementation_paths`. Each packet names its component, and that
   component now lists the crate:
   - `src/node115-locus-scalar-root` (c30026d7a1, `RE-009-i11359-locus-scalar-root`, "Component ID: `abci`") goes to abci.
   - `src/node115-risk-outcome-pairs` and `src/node115-risk-set-rmp` (fafd0b65c6, `RE-007-risk-outcome-pairs`, `RE-007-risk-set-rmp`, #3916)
     go to risk.
2. **Vendored crates without a licence file.** `src/node115-risk-outcome-rmp/vendor/` (9a53e647e5) holds fixed-hash 0.8.0, impl-serde
   0.4.0, primitive-types 0.12.2 and uint 0.9.5. These are published without a licence file, though each declares `MIT OR Apache-2.0`.
   Following the precedent in `RE-011-node115-l1-block-number-precompile`, each crate now has `LICENSE-MIT` and `LICENSE-APACHE2` from
   `paritytech/parity-common` at the commit in its own `.cargo_vcs_info.json`. The crate subdirectories have no licence files at those
   commits, so the files come from the repository root. Nothing else in the published trees changed. The commits and digests are in
   `offline.log`.

After both fixes: `Verified SBOM: 382/382 src/ dirs owned, 414 offline hl-node lock packages (0 external sources), 231 vendored crates
licensed`, and the 8 negative controls are rejected. The last refresh had 361/361, 385 and 224. `RE-007-node115-risk-outcome-rmp/verify.py`
still reports 10/10 FDEs with the licence files present.

## Reproduce

```sh
python3 research/work-items/RE-002-i3929-release-source-license-bom/audit.py --verify
python3 research/work-items/RE-002-i3929-release-source-license-bom/audit.py --self-test
python3 -m pytest -q tests/test_audit_i8595_source_license_bom_115.py
```

`offline.log` records the audit at three points: before the change, with the ownership fix only, and with both fixes.

## Limitations

- `bom.json` in the BOM packet is still the `3c97b53776` snapshot, so `--exact-snapshot` reports drift. The monotonic test passes. The
  snapshot and its README table need a refresh together, which this packet does not do.
- Repeat this check whenever areas 2 and 3 add crates. The audit fails closed on both kinds of regression.
