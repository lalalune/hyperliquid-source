# RE-008-alt-serializer-reserve • #3926 #3928 #3918

Static Linux x86-64 hl-node #115 at artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline c5a891971. Which serializer runtime calls can be placed using
compiler contexts and peer calls outside the four assigned components?

## Method

The five RE-001-node115-first-party-serialize census packets (base and
waves 2 through 5) supply the Rust 1.95.0 ThinLTO candidate bodies,
relocations and FDE identities. Reuse these archived outputs after
digest checks. The local offline harness test builds contain no unit
tests. The Python replays exercise the actual comparisons.

* Index held-out sites from components other than consensus, staking,
  EVM and info-api. Check the SHA-256 and exact FDE of each witness
  and require all compiler bytes outside the original masks to agree.
* Key on relocation kind and up to 12 **compiler** bytes on each side
  of the field. For direct calls also partition by the observed text
  clusters below 0x2f00000, from there to 0x47d0000 and above. This
  partition is a local placement heuristic. GOT references are shared.
* Require at least two distinct witness FDEs and unanimous destinations
  across every occurrence. linked-comparison.json retains a witness pair with
  offsets and the number of supporting FDEs for each prediction.
  Discard every direct call except E8 to a registered RawVecInner
  do_reserve_and_handle helper. In exploratory comparisons matching
  instruction context alone conflated distinct field writers.
* Confirm GOT operands as RIP-relative loads or indirect calls. Require
  memcpy via GLOB_DAT or a RELATIVE pointer to a registered Rust helper.
  Determine the complete plan before comparing selected target bodies.

## Results

163 full FDEs span 95,272 previously compared bytes. Place 997 rel32
fields to gain 3,698 raw-equal bytes. The 424 reserve calls split across
0x231e050, 0x43bd910 and 0x5963a10. The other 573 sites use memcpy,
serde_json Error::syntax, core panic or overflow helpers.

Only the three staking SerEnumFam23 copies at 0x29ac1e0, 0x46d4c00
and 0x50d4950 are now entirely raw-equal. Their harness names are
unjailSelf, jailSelf and voteJail. No new FDE coverage or identity gate
is claimed. Keep 1,674 compiler masks on the other 160 windows, including
type-specific calls and data references. Every linked field mutation
and every first-byte mutation must fail under this reduced mask. Tests
reject disagreement and multiple witnesses within a single caller.

The registry retains each prior candidate. linked.bin concatenates
compiler bodies with only predicted operands rewritten. linked-comparison.json
keeps remaining masks, raw differences and hashes. The target was never
executed.

## Offline replay from repository root

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_TARGET_DIR="$PWD/work/target-consensus-evm-alt"
python3 -m unittest -v tests/test_alt_serializer_reserve_115.py
(cd research/work-items/RE-008-alt-serializer-reserve && sha256sum -c MANIFEST.sha256)
```

See offline.log for the pinned Cargo checks and census tests.

The original wave 4 verifier treats each sibling records.json as a
separate set of FDEs. Its overlap check rejected the replacement for
0x2ed7ce0 because the Info API packet used that filename. Both packets
now use linked-comparison.json for replacement evidence, following the
earlier #3921 convention. Registry IDs, extents and its overlap check
are unchanged. The original wave 4 tests are part of offline.log.

## Signing reference replay

The 258-window historical signing reference inventory on fbba4e4cf
failed at references.py:111 after placement because some current rows
no longer have a relocation pointer. Reading the original sources alone
then changed helpers.tsv for seven overlapping serializer helpers.
Select the saved candidate by ID and windows.tsv source digest, checking
component, target, bounds and native hash through each replacement.
Reuse the verified original source for overlapping helpers after checking
the active comparison. No recorded TSV or negative result changed.
The command below reproduces all 2,467 operand sites, 559 destinations
and the 300-helper inventory. See offline.log for all four hashes.

```sh
python3 -B research/work-items/RE-008-node115-consensus-signing-bindings/references.py
```

## Historical EVM replay

After placement, the #3918 remaining-relocations replay reproduced only 12
of 58 replacements. Its second phase looked through its own candidate layer
only. Both phases now select the same archived census candidate. This restores
the original 58 windows and 208 placements with the original negative
controls. The three historical tests are recorded in offline.log.
