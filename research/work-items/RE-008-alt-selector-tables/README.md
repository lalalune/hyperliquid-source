# RE-008-alt-selector-tables • #3928 #3926 #3918

Static Linux x86-64 hl-node #115 at artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline f87de6c07. Can the remaining compiler references of the 77
visit_str FDEs from RE-001-node115-first-party-byte-census in staking,
consensus and EVM be predicted from other sites and read-only data?

## Inputs and placement

* Recompile src/node115-first-party-byte-census with rustc 1.95.0,
  edition 2021, rlib, opt-level 3, overflow checks and --emit=obj.
  Preserve the census codegen settings for this object. Compare the
  full body hash and every relocation type, offset and addend with
  the archived inputs. Generation checks two independent builds.
* Follow R_X86_64_64 relocations of the object slice, including addends
  into merged constant pools. Search .data.rel.ro using R_X86_64_RELATIVE
  destinations in .rodata. Match every string in order and every u64
  length. There are 18 different lists. For instance the only precompile
  outcome slice is at 0x64373c8. EvmTxType has three copies.
* Predict the slice by ascending FDE rank within a list and format.
  JSON uses the first two copies. Infer call destinations from the
  final E8 in each of 20 held-out visitors from other components.
  Require pairwise agreement for each format, copy and error kind.
  The final two RMP CDepositAction copies use different slices but
  share the third error helper. Field versus variant classification
  follows the census label because the compiler harness shares a
  stand-in error routine. No helper body equivalence is inferred.
* For 36 switch references solve every signed arm offset against the
  candidate FDE and require a unique table. For 122 vector references
  take the lowest aligned address matching the compiler constant.
  These copy order and pooling rules are local hypotheses for this ELF.

## Result and limits

All 312 fields were encoded from destinations before comparing against
the selected .text bytes. All 16,031 bytes agree without masks across
63 staking, eight consensus and six EVM windows. This removes 1,206
differing bytes without adding coverage. records.json retains the prior
difference offsets, candidate addresses, peer calls and linked hashes.
linked.bin contains the re-encoded compiler output. A bit change in each
linked field fails raw comparison. An opcode mutation in each FDE fails
even with the old mask. The tests also reject a shortened and a reordered
key list. This preserves existing component labels, including governance
selectors. No claim about full decoders, business logic, or identity.

## Offline replay from repository root

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_TARGET_DIR="$PWD/work/target-consensus-evm-alt"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-first-party-byte-census/Cargo.toml
python3 -m unittest -v tests/test_alt_selector_tables_115.py
(cd research/work-items/RE-008-alt-selector-tables && sha256sum -c MANIFEST.sha256)
```

The test rebuilds, links and checks the committed registry and both
outputs. The captured executable was never run. See offline.log.
