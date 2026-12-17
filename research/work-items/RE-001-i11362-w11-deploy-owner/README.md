# RE-001 / #11362 / #3929: 0x55b2720 deploy ownership qualification

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are link-time ELF VAs. Source baseline
`66b3e2bb79d933d5cc99a5e6f502f47ec9e2f889`; fetched origin/main
`55710c1d70090f32f07ae1040f0c28e1297a34e4`. Only this new packet is changed.
No captured code was executed or emulated. New extraction code is MIT.

## Result and ownership limit

**The instantiated body is the first-party HIP-3 deploy dispatcher used by the
stack previously called timed. Exact source symbol, type parameters, and the
exclusive source-component owner are not established.** This packet does not
invent a source name or promote a component allocation to a source fact.

The blocking ambiguity is concrete: the location census assigns `assets` to
this extent, while prior operation-specific packets allocate pieces of the
same deploy dispatcher family to both `dex-registry` and `exchange`.
The body references `l1/src/asset/pdi.rs:32:14` only at two out-of-line
error paths. Those metadata references establish use of PDI code, not that
PDI owns the encompassing deploy dispatcher. Two more locations identify
`library/std/src/sync/once.rs:219:20`; these likewise do not make the whole
function a std implementation. No enclosing deploy source path or original
symbol is supplied by these four references. An exclusive owner remains null.

This is a bounded qualification of an actual ownership ambiguity, not closure
of #11362 or a new function-coverage denominator. Prior packets already establish
the timed-stack role; this packet adds the full-body twin comparison and complete
selected-body call/location measurements. No additional function is claimed as
newly resolved. The companion `0x55b8420` is measured only to check its direct
edge and existing clearinghouse location evidence.

## Static evidence

`measurements.json` retains exact instruction bytes for calls, location loads,
selected argument-flow anchors, full dispatch tables, and every differing
instruction of the timed/recording pair. `raw.txt` independently confirms the
FDE extents and selected instructions with GNU binutils. Nearest-symbol labels
printed by objdump are not function names or ownership evidence.

- FDE `[0x55b2720,0x55b841b)`: 23,803 bytes, file offset `0x55b1720`,
  body SHA-256 `ca24931f2f5facf183f72e9e7757e8c492f17b2fffbe5cfbd427f5da8234223b`.
  The parsed FDE/CIE/LSDA coordinates are retained, independently of generated
  catalogue and unwind-start tables. Linear decoding covers all bytes and yields
  4,797 instructions. This does not establish every CFG edge or runtime reachability.
- Calls: 241 sites, 112 direct, 119 RIP-relative indirect and 10 register-indirect. All direct targets,
  indirect slots and RELATIVE-resolved target addresses are retained. Register-indirect
  targets are unresolved by this extraction. Callee
  bodies are not thereby validated. Calls on unwind paths are included.
- Whole `.text` E8/E9 candidate search, validated from each containing FDE start,
  finds one direct incoming edge: `0x52564be` in `[0x52563e0,0x52564d8)`.
  That wrapper calls the existing action-clone candidate `0x5201f30` at
  `0x52564ad`, then passes its stack image in RCX and preserved values in
  RDI/RSI/RDX. The wrapper has direct callers at `0x551e333` and `0x55fa998`.
  No `.rela.dyn` RELATIVE pointer targets the selected dispatcher or wrapper.
  This is not an exhaustive census of computed indirect callers or address-taking.
- The dispatcher reads the tag byte from RCX at `0x55b2750`; its table at
  `0x92729c` has 18 checked instruction-boundary destinations. Entry 11 is
  `0x55b2a54`. The corresponding serializer table at `0x5fbdf4` selects
  `0x28c2852`; the existing adapter packet binds it to `Hip3DeployAction`,
  `setSubDeployers`, `dex` and `subDeployers`. The serializer is decoded, not run.
- At `0x55b7835` and `0x55b7849`, the same descriptor `0x64aa638` points to
  `l1/src/asset/pdi.rs:32:14`. The following indirect calls are recorded.
  At `0x55b6c2d` and `0x55b7804`, descriptors refer to std Once.
- A call at `0x55b5068` enters `[0x55b8420,0x55b93e8)` (4,040 bytes).
  Its `0x55b92a2` location load identifies
  `l1/src/dex_registry/clearinghouses.rs:11:29`, confirming the existing edge
  packet. This supports registry use; callee ownership does not transfer to callers.
- Data references include the prefixes of messages about disabling DEXes,
  halted assets, quote-token migration and annotation updates. Stored prefixes
  are explicitly bounded byte previews, not inferred Rust string lengths.

## Instantiation versus source owner

The recording counterpart `[0x55aca20,0x55b271b)` also has 23,803 bytes and
4,797 instructions. Every instruction has the same relative offset, size and
mnemonic. There are 328 byte-different instructions, all preserved as exact
pairs; no normalization masks or byte-equivalence credit are applied.
For example, at relative offset `0x36b` the timed copy adds `0x7c0` to RSI,
while the recording copy adds `0x1330`. Direct helper calls and table references
also differ. Both entry tables have 18 valid destinations. This independently
supports two compiled versions of the same operation with differing layout and
helpers, without proving a particular generic type spelling or Rust source file.

The prior `assets` census is source-use evidence, not proof of exclusive owner.
The operational label belongs to the first-party deploy body. Library calls,
PDI error locations and registry helpers remain dependencies/users of that
body; they do not justify assigning its complete 23,803 bytes to their source
owners. Conversely, operation-level Rust implementations in multiple components
do not establish where the original encompassing function was defined.

## Reproduce and validation

From repository root, Python 3.12.3 and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-i11362-w11-deploy-owner/replay.py
(cd research/work-items/RE-001-i11362-w11-deploy-owner && sha256sum -c MANIFEST.sha256)
```

Replay verifies the target digest, reparses FDEs/relocations directly, decodes
selected bodies with x86-64 Intel detail enabled and skipdata disabled, rescans
direct incoming edges, and compares every output field with committed measurements.
`--write` regenerates only measurements in this packet. It never runs a target.
Shared read-only parser dependencies and their hashes are in `provenance.json`.
Controls reject an interior FDE start, changed E8 displacement, shifted location
address and substitution of arm 12 for arm 11. They validate evidence selectors,
not target behavior. `replay.log` retains the successful focused run.

Exact independent raw checks (GNU binutils 2.42):

```sh
readelf --debug-dump=frames artifacts/node/115/hl-node | rg "55b2720|55b841b|55aca20|55b271b"
objdump -d -Mintel --start-address=0x52564a0 --stop-address=0x52564d8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x55b7835 --stop-address=0x55b785b artifacts/node/115/hl-node
```

`make -j2 doctor`, `make -j2 verify`, and `make -j2 reproduce` passed;
verbose logs are under ignored `work/w11-{doctor,verify,reproduce}.log`.
Doctor reports Ghidra unavailable; this extraction needs only installed static
parsers and binutils. No native-provider claim is made. Full suite/catalogue is
reserved for the coordinator. No Rust implementation or equivalence comparison
is claimed, and no progress gate or shared inventory is changed.

## Prior evidence and next question

- `RE-010-node115-set-sub-deployers-adapter`: already establishes timed/recording
  stack labels, incoming call and action-image interpretation; those names are inferred.
- `RE-001-node115-fde-component-ownership/location-functions.tsv` and
  `RE-004-node115-assets-closure/records.json`: list this full extent under assets
  from PDI location use; that allocation cannot settle the source-owner question.
- `RE-010-node115-exchange-annotation` and `RE-010-node115-dex-disable-precedence`:
  different semantic projections of the direct dispatcher family.
- `RE-001-node115-loc-edge-55b92a2`: prior clearinghouse error-edge evidence.
- Final fetch also adds `RE-010-i3920-dex-registry-ownership-annotation-state-projection`.
  Its README was reviewed directly from origin/main: it independently traces
  registry and annotation-store receivers in both copies, but explicitly leaves
  original module ownership unresolved. Those selected-path projections are
  prior work, not new claims of this packet.

These relevant prior records and parser files have no differences between the
working baseline and the fetched origin/main used for review. The next needed
fact is an enclosing source/symbol/type witness that distinguishes the deploy
orchestration module from its registry helpers. Without it, a unique source-owner
assignment would be speculative; the requested exact-owner acceptance is still open.
