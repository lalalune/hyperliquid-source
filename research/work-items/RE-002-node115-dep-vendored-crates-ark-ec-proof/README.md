# RE-002 #3929 · ark-ec in the default BN254 pairing provider

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis at base `9daf9eb398a6d9318f8320303a9c3658aa72ce79`. Only this packet changes.

## Evidence

Change types: non-ui

Proof of change: The [BN254 glue analysis](../evm-bn254-precompiles-115/README.md)
stopped at the provider. This replay connects its pairing dispatch to seven
checked ark-ec locations across the pairing path and a separate affine conversion.
It independently corroborates the default table described in
[RE-021](../RE-021-blake2b-lookup-115/README.md) and distinguishes two
compiler-generated iterator bodies by what they actually do.

Runtime logs: [Offline output](offline.txt) records ten decoded FDEs, branches,
RELATIVE targets and three decoded corruptions. Addresses are PIE-relative hex.

Test results: Linux AMD64, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32.
Initial checkout preflight passed make doctor and make verify (analysis ready,
exact rebuild unavailable). From repository root the following packet checks passed.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-ark-ec-proof
python3 -B "$p/verify.py" >work/ark-offline
diff -u "$p/offline.txt" work/ark-offline
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To reproduce the additional source check, obtain the public locked input once.
Only the download requires network access. The verifier never executes the archive.

```sh
curl -sSfL https://static.crates.io/crates/ark-ec/ark-ec-0.5.0.crate -o work/ark.crate
python3 -B "$p/verify.py" work/ark.crate >work/ark-archive
diff -u "$p/archive.txt" work/ark-archive
```

## Observations

* The pairing body reads the cell at 64fe3d8 through 64ec358. The nonzero
  state branch at 5c16379 calls 5bee2d3 and rejoins at 5c1637f. The initializer
  supplies the cell through two stack pointers and passes table 64c0088.
  The Once body saves and reloads RDX/RCX as RDI/RAX and calls +20 at 5c87e44.
  That relocation selects 5bee2a0, distinct from the +18 entry 5bee500.
  On the non-null path it writes 1 and table 64bff60 into the supplied cell.
* The +40 call at 5c16395 therefore selects 5bec910 for this provider.
  A nonzero stack word at +58 permits the call at 5bed510. RDI points to
  stack +1c0, RSI to +48 and RDX to +10. The caller tests the output via
  5c26360 and conditionally 5c26470 on the second half (+180 bytes).
  The false branch clears AL before the byte store at result +8.
* The callee 5c331e0 calls 5c265a0 at two sites and 5c0be80 at one.
  Their ark-ec records identify G2 preparation (g2.rs 107) and the two
  inner coefficient reads (bn/mod.rs 76 and 82). All four coefficient
  checks compare cursor +50 against end +60 and advance by c0 on success.
  The two outer passes step 68 bytes per pair. They save different locations
  (95 and 99) at stack +10 before converging on 5c341bd when exhausted.
  Pairing line 108 uses its own jne edge. Affine line 341 is independent.
  All seven resolve through six calls via 64df830 to 1680c10.
* [Inventory](../RE-002-node115-vendor-inventory/inventory.json) and
  [build provenance](../RE-002-build-provenance/provenance-115.json) agree
  on four unversioned paths beginning at file offset 43e46b. The verifier
  joins the path pointers to lengths and line/column pairs and checks each
  against an actual unwrap token. [Source excerpts](locations.json) retain
  all literal .unwrap() lines in those files under [MIT](LICENSE-MIT).
  The [sv2 lock](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock)
  pins ark-ec 0.5.0, archive SHA-256
  `43d68f2d516162846c1238e755a7c4d131b892b70cc70c471a8e3ca3ed818fce`,
  whose VCS metadata reports 7ad88c46e859a94ab8e0b19fd8a217c3dc472f1c.

## Interpretation and limits

The catalogue labels 5bec910 as revm-precompile 36.0.3 bn254_pairing_check,
5c331e0 as multi_pairing and 1680c10 as unwrap_failed. The call graph and
source checks support the 0.5.0 reference used by the [earlier link
packet](../RE-002-node115-ark-ec-link/README.md). They cannot exclude a
local fork or identify private changes, feature selection or the original lock.
The two rust-core windows 5c0be80 and 5c265a0 retain 326 and 193 raw byte
differences respectively (336 and 232 relocation bytes). These are attribution
leads only. No new linked window, normalization mask or gate is claimed.
The offline sv2 fetch failed on missing alloy-primitives, so no new full Rust
build was compared. Offline replay uses retained excerpts unless given the archive.

FDEs come from .eh_frame. Reachability follows local direct branches and
fallthrough with returning calls, excluding exception edges and indirect
jump targets. This checks selected instruction sequences and bindings, without
proving path feasibility, global provider exclusivity, runtime activation,
or arithmetic equivalence. Controls re-decode modified instructions after
digest verification, changing dispatch +40 to +38, Once +20 to +18 and
the coefficient stride from c0 to 80. No captured code ran.
