# RE-002 #11364 / #3911 · Transport unwind sweep, packets with their own builder

- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically, never executed.
- **Toolchain**: `rustc 1.95.0`, offline, through the owning packets' own build scripts or build functions.
- **Claim**: observation. No byte window and no acceptance gate changes.
- **Scope**: #115 code windows of component `transport` without an equal unwind record in a committed packet: 17 windows
  of node code and 25 of dependency code compiled for transport types (at `3d8b6f3c93`). The sources checked are the ledgers that
  `tools/unwind_registry.py` imports, the `RE-006-node115-transport*` packets and the FDE data windows of the
  `RE-002-i11364-elf-layout-data-*` packets. Windows with an equal record in any of these are left out here.

## Question

Do the builds that reproduce the code of these windows also give the `.eh_frame` record and the LSDA of #115?

## Result

21 of the 42 windows are bound: 19 equal (1,400 FDE bytes, 539 LSDA bytes) and 2 that differ only by trailing
`DW_CFA_nop` padding. Two of the 19, `0x4771f70` and
`0x47855c0`, had a padding verdict before ([results.tsv](results.tsv), [harnesses.tsv](harnesses.tsv), [offline.log](offline.log)).

| Build | Equal | Padding |
| --- | --- | --- |
| RE-005-node115-transport-runtime-logic-byte-matches | `0x5aac6a0` | |
| RE-006-i3911-transport-dec24-rw-action-factory | `0x476ff50` | |
| RE-009-node115-storage-abci-debug-byte-matches | `0x5a2ead0` | |
| RE-012-i3911-alert-save | `0x4773b90` | |
| RE-012-i3911-alert-writer | `0x4783f20` | |
| RE-012-i3911-rwlock-delay-entry | `0x4771f70 0x477e2b0` | |
| RE-012-node115-json-framing | `0x2d4e520 0x476f4a0 0x476f710 0x476f920 0x4774800 0x4781f10` | |
| RE-012-node115-profiled-mutex-site-constructors | `0x4760340 0x4765b30` | |
| RE-012-node115-registry-keys | `0x47855c0` | `0x4785a10` |
| RE-012-node115-rw-observers | | `0x47649a0` |
| RE-012-node115-tcp-stream-polls | `0x477d440` | |
| RE-012-node115-timed-acquire | `0x4765e70` | |
| RE-012-node115-transport-evm-decode | `0x26ff830` | |

Transport windows by best record over all the sources named under Scope (`verify.py --coverage`, at `b2feeec38f`; other
packets have closed some of the 42 windows since the sweep began):

| | Node code, before | after | Dependency code, before | after |
| --- | ---: | ---: | ---: | ---: |
| equal | 235 | 242 | 284 | 288 |
| padding | 0 | 0 | 0 | 1 |
| none | 10 | 3 | 22 | 17 |
| total | 245 | 245 | 306 | 306 |

## Method

[verify.py](verify.py) reuses the ledger, report, recheck and controls of the
[first transport sweep](../RE-002-i11364-unwind-sweep-transport/README.md). `RECIPES` holds one command per packet. A
compiled function is bound to a #115 window only when its code equals the window outside relocation fields. Then the
FDE (CIE, CFA program, personality) and the LSDA are compared by the rules of `tools/unwind_compare_115.py`. The
binding may come from another packet than the one that registered the window.

- **Linked probes.** Executables linked with `--emit-relocs` keep every `.text` relocation. `Linked` reads their
  functions and FDEs through the interface of the object reader. Two such probes occur, in the profiled-mutex build.
- **Older sources.** Six packets no longer give their code with the present `src/net-utils` and `src/node115-base`.
  `SOURCE` names the revision of `src/`, `tools/` and the packets that is unpacked under the scratch directory for them.
  Three of these need a small change of the unpacked driver, because the shared modules had already changed at that
  revision: `registry-keys` gets two constants and a sleep function that the reporter imports, `json-framing` re-exports
  two more modules, and `timed-acquire` no longer re-exports a moved type. None of these edits touches the source of
  the function that is compared, and the code comparison decides. The report writers are the exception, see below. The committed packets do not change.

## Relation to transport wave 4

[Wave 4](../RE-002-i11364-unwind-sweep-transport-wave4/README.md) landed while this sweep ran and has equal records for six
windows that this sweep had also bound (`0x154f790 0x2ce1590 0x4770830 0x4774080 0x47742b0 0x47744e0`). They are left out.

## Observations, inferences, unknowns

- Observation: no bound window differs in call-site ranges, CFA program or personality.
- Observation: `0x4771f70` and `0x47855c0` had eight-byte padding as the last FDE of their object. The scratch copy adds
  one function (`TAIL`) after them, and the records are equal. [RE-006 wave 3](../RE-006-node115-transport-4of4-dec24-unwind-wave3/README.md)
  describes this rule of LLVM. It shows that such an arrangement gives the record of #115, not the original neighbour.
  The same addition does not change the padding of `0x4785a10`.
- Observation, report writers (`0x476f4a0`, `0x476f920`, `0x476f710` and its copy `0x2d4e520`): the sources at `64667fec4e`
  give 615, 615 and 518 bytes, #115 has 621, 621 and 521. `REPORT_WRITERS` makes two changes in a scratch copy, and code,
  FDE and LSDA are then equal:
  - One more function in `record_writer.rs` takes the address of `drop_in_place::<io::Error>`. Without it the compiler
    passes the error by value to its private copy; #115 passes its address (`0x476f710` +0x1b0). Result: 622, 622, 522.
  - `Drop for Liner` has no `#[inline]`. With it, `Liner::writer` is exported and called through the GOT (6 bytes); #115 calls it
    directly (5 bytes, `0x476f8ae`). Result: 621, 621, 521.
- Inference: in #115 the drop of `Liner` is not marked `#[inline]`. `src/node115-base/src/liner.rs` marks it; that file is not
  changed here, because the effect on the other windows that use it is not measured.
- Unknown, node code without a comparison (3):
  - `0x476fb90`: not reproduced by the timed-acquire build at 15 or 3 codegen units.
  - `0x477dea0`, `0x4784130`: new since the sweep. Their packets ([one](../RE-012-i3911-rate-buckets-tracker-load-477dea0/README.md),
    [two](../RE-012-i3911-rate-buckets-new-4784130/README.md)) state equal unwind records, but not in a ledger that is read here.
- `0x4785a10` has only a padding verdict here; a later packet has an equal record.
- Relocation placement, callees and data are separate questions. This is not an identity claim for the module.

## Reproduce

    P=research/work-items/RE-002-i11364-unwind-sweep-transport-builders
    python3 -B $P/verify.py                  # recheck 21 rows and six controls, no compiler
    python3 -B $P/verify.py --coverage
    CARGO_BUILD_JOBS=4 UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --build --report
    python3 -m unittest -v tests.test_unwind_sweep_transport_builders_3911_115

The 13 builds took about 35 minutes at four jobs. They ran in six groups, and `--merge` joined the ledgers. Entries of
builds that this sweep does not need any more, or that a later build of the same packet replaced, were removed first.
The packets in `SOURCE` need the Git history back to `64667fec4e`.
