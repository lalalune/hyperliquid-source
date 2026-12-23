# RE-002 node 115: rust-core owner corrections 1 (serde impls tagged core)

Lead review for issue 11390. Three registered node 115 windows (848 bytes) in `dep-rust-core-01.json` carry `dependency`
rust-core, but the legacy symbol in their own label names a trait impl that serde defines. This packet retags them
`vendored-crates`, the tag the registry gives serde (195 of 198 serde-crate labels in the catalogue). No extent, body,
relocation, label or credit count changes; the windows stay registered and compared. Only the per-dependency split moves:
848 bytes from rust-core to vendored-crates.

### Rule

A window belongs to the crate that defines the function item its recorded symbol names (RE-002-node115-alloc-owner-corrections-2).
For a legacy symbol `<A as B>::f` the orphan rule puts the impl in the crate of A or of B. `correct.py` takes the root crate of A
when A is not a sysroot type, otherwise that of B. drop_in_place glue is left out (it stays rust-core, alloc corrections 4).

| Window | Bytes | Symbol | Impl crate |
| --- | ---: | --- | --- |
| `0x1df18c0` | 299 | `<core::marker::PhantomData<T> as serde::de::DeserializeSeed>::deserialize` | serde (serde trait, core type) |
| `0x3f84cb0` | 299 | the same item, a second identical body | serde |
| `0x5c4f000` | 250 | `<<serde::de::WithDecimalPoint as core::fmt::Display>::fmt::LookForDecimalPoint as core::fmt::Write>::...` | serde (type defined inside a serde function) |

RE-001-node115-function-owners `owners.tsv.gz` gives all three `proved crate:serde` by `registered-symbol`, which agrees.

### Reproduce

    python3 research/work-items/RE-002-node115-core-owner-corrections-1/correct.py --scan
    python3 research/work-items/RE-002-node115-core-owner-corrections-1/correct.py
    python3 tools/run_tests.py --only tests/test_core_owner_corrections_1_115.py

`--scan` lists rust-core windows whose legacy label symbol names an impl outside core; the pre-change list is
[scan.tsv](scan.tsv). The check fails if a listed window is missing, registered twice, has another extent, no longer names
the serde impl, or is not vendored-crates. `--apply` changes only the recorded `from` tag and keeps the registry file
formatting. [offline.log](offline.log) holds the before, apply and after runs.

### Left out, with reasons

- `0x3f41600` (`node115-signer-error-drop-3f41600`): its symbol names `probe::Payload`, a harness stand-in for an unknown
  type, so the crate the scan reads is not the node crate.
- Owner-table rows that disagree with a rust-core registration where the registration is right:
  - `crate:stable` (6 stable-sort windows): the table reads `core::slice::sort::stable` as a crate named `stable`.
  - `sysroot:alloc` on 27 `drop_in_place::<vec::IntoIter<T>>` windows (`foundation-vec-drop-variants.json`): drop glue stays rust-core.
  - `crate:h2` on `0x2e856a0`, `0x2e856d0`, `0x2e8a1a0` (`Error::source`, `provide`, `cause` on `h2::Error`; 3, 1 and 3 bytes):
    the bodies only return None or return, so they are the provided methods of the trait, defined in core.
  - `crate:anyhow` (2) and `sysroot:std` (3) on drop glue, and 3 std `Once::call_once` closure shims (`Y` paths, as alloc corrections 5).
- The serde_core and alloc rows the table lists for rust-core windows were already retagged on main (alloc corrections 5).
