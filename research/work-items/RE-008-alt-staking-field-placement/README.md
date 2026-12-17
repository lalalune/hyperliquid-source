# RE-008-alt-staking-field-placement • #115 staking field matchers

Can all 189 remaining PC-relative references in the 60 registered staking
state field visitors be predicted from compiler objects and data sections?
This #3928/#3926 follow-up uses the source and build plan at
3cb18a234 in [the original packet](../RE-008-node115-staking-state-field-visitors/README.md).
The target is Linux x86-64 hl-node #115 at artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are unrebased ELF VAs. No captured program was executed.

## Evidence

The write pass compares two independent objects from
src/node115-staking-field-visitors/src/lib.rs. It uses the original
rustc 1.95.0 (59807616e) edition 2021 library build, PIC, opt-level 3,
overflow checks on, LTO off for ET_REL inspection. The ELF readers,
function names and starts come from the original verify.py. The replay
constructs every destination before comparing native method bytes.

* 39 switch tables each have one complete match. For each four-byte
  aligned base B in .rodata the first word must satisfy
  B + signed_word = method_start + first_compiler_arm. Check every
  other arm relative to the same B. At 0x2ba6950 (4,147 bytes), the
  loads at +20 and +51 select 31 and 16 entries at 0x608d08 and
  0x608d84. A one-byte change in just the last arm fails the search.
* 140 constant loads use the first 16-byte aligned occurrence of the
  entire compiler vector. This is a layout hypothesis because substrings
  recur in key lists. The replay records the unfiltered hit counts.
* Five 33-byte signer_to_last_manual_unjail_time references use the
  occurrence nearest the method's own first switch table. Each key has
  eight copies. Five external bcmp references use the sole GLOB_DAT
  entry with that symbol in .rela.dyn.

## Comparison

Applying destination minus the VA following each four-byte field to
the compiler body makes all 36 previously masked FDEs (30,009 bytes)
raw-equal. The full original set moves from 24 to 60 exact methods and
36,671 to 37,422 exact bytes (+751). The other 24 are unchanged. No
relocation masks remain in this set. records.json retains all prior
difference offsets and the chosen VAs. linked.bin contains the resulting
compiler output. All 189 independent +8 shifts and 36 opcode mutations
fail comparison. The registry retains the original inputs under
prior_candidate. No additional extent or component gate is claimed.
The field selectors do not establish the consuming deserializers or
staking transitions. Next check field selection through the caller's
unknown-key and duplicate-key branches.

## Reproduce

Run from the root using Python 3.12.3 and Linux x86-64. The last command
regenerates the packet outputs and registration. The tests replay the
comparison without writing them. See offline.log for observed results.

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_TARGET_DIR=$PWD/work/target-consensus-evm-alt
p=research/work-items/RE-008-alt-staking-field-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-staking-field-visitors/Cargo.toml
python3 -m unittest -v tests/test_alt_staking_field_placement_115.py tests/test_node115_staking_field_visitors.py
python3 "$p/replay.py" --write
```
