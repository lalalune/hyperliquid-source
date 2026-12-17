# RE-008-alt-serde-bytes • #3926 #3928 #3918

For Linux x86-64 hl-node #115 at artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
can the first three Serde field visitor censuses be linked without
using the selected functions' displacements? Baseline 7b2ea6e3e.
All coordinates are unrebased ELF virtual addresses. Static reads only.

## Evidence

The thinlto, wave2 and wave3 RE-001 first-party Serde packets provide
110 complete staking, consensus and EVM FDEs with matching unplaced
Rust code. Wave 2 uses the same Rust source as the first harness.
The wave 3 selections are all in harness_main. The new build matches
each entire compiler body hash and relocation kind, offset and addend.
The parser handles extended section numbers in the wave 3 objects.
compiler.json retains each method's call symbols and local switch
arms, keyed by its prior census symbol. The original build's symbol
hash suffix can differ from the new build.

* Reconstruct 35 switch tables from the ET_REL section relocations.
  Each entry must belong to the same compiled method. Find each whole
  vector of signed deltas to basic blocks uniquely in .rodata.
* Search .data.rel.ro RELATIVE pointers and lengths for each complete
  ordered name slice. The recorded table_va is excluded from selection.
  Infer the table copy by increasing code region (cuts at 0x2f00000
  and 0x47d0000). Four deposit copies instead follow code order.
  The extra Reth115 literal followed by bLegMap is excluded in favor
  of the gas and variant contexts. These layout rules are specific to
  the observed cluster.
* Map the four compiled unknown_field and unknown_variant specializations
  to JSON and MessagePack by their observed copy families. This format
  mapping is an inference. Recheck the disjoint error-call witness pairs
  in RE-008-alt-selector-tables. The visit_bytes runtime path adds
  String::from_utf8_lossy, two _rjem_sdallocx sites and _Unwind_Resume.
  Orderbook 0x23bc9c0 and action-wire 0x23c1690 agree on all four
  destinations. Check both GOT referents against .eh_frame.
* Apply S + A - P to the archived compiler code. linked.bin holds that
  output. linked-comparison.json keeps all field predictions, source
  hashes, original differing byte offsets and witness calls. Check the
  full target body only after constructing the plan.

All 79 staking, 21 EVM and 10 consensus methods move from normalized
to exact comparisons, gaining 2,598 equal bytes over 54,944 previously
compared bytes. No masks remain. Each of 671 changed operands and
110 changed first bytes independently breaks equality. The unit tests
also exercise a wrong switch arm and a wrong key. No new extent or
gate. These comparisons do not close the error helpers, unwind data,
parent deserializers or component behavior. Next trace their callers
to determine which visitor copies receive buffered byte input.

## Offline reproduction

Use Linux x86-64, Python 3.12.3 and rustc 1.95.0 (59807616e), from
the repository root. The locked release manifests select opt-level 3,
overflow checks and ThinLTO. Use a fresh target directory to avoid
duplicate CGUs. The Cargo test builds contain zero unit tests.
offline.log records the comparison and Python controls.

```sh
export CARGO_TARGET_DIR="$PWD/work/target-consensus-evm-alt" PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-008-alt-serde-bytes
for manifest in research/work-items/RE-001-node115-first-party-serde-{thinlto-census/harness,wave3-census/harness_main}/Cargo.toml; do
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --offline --locked --manifest-path "$manifest"
  cargo +1.95.0 test --offline --locked --manifest-path "$manifest"
done
python3 "$p/replay.py" --deps "$CARGO_TARGET_DIR/release/deps"
python3 -m unittest -v tests/test_alt_serde_bytes_115.py
python3 -m unittest -v tests/test_first_party_serde_{thinlto,wave2,wave3}_census_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Omit --deps to replay directly from the archived compiler output.

## Consensus replay compatibility

After registration the RE-008-i3926-consensus-peer-relocations self-test
reported a placed.bin mismatch. Its input filter skipped consensus rows
wrapped by any later packet other than itself. Follow the stored full
prior candidates back to its original census directories before grouping
peers. This recovers the historical 116-window comparison without
changing its algorithm, placed/rejected bytes or comparison.json.
Recheck with the command below, including staged catalogue validation.

```sh
python3 -B -m unittest -v tests/test_consensus_i3926_peer_relocations_115.py
```
