# RE-008 #3928 · Staking byte-sequence visitors

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. At 8d937f7e7f the staking shard covered the calling
MessagePack readers but lacked these ten direct callees. Can the existing
[vote-tracker](../RE-008-alt-vote-trackers/harness/l/src/lib.rs) and
[global-vote](../RE-008-alt-global-votes/harness/l/src/lib.rs) Rust harnesses
explain their full FDEs and exception paths?

## Evidence

All numbers below are unrebased ELF VAs. The caller E8 instruction resolves
to the start shown. The diagnostic is a target pointer/length pair whose
R_X86_64_RELATIVE addend points at the exact compiler string
`struct NAME with N elements`. This distinguishes the three-field
ValidatorState from the two-field record with the same name.

| Call site | FDE [start, end) | Record | N |
|---|---|---|---:|
| 0x1a67a71 | 0x1807ff0..0x18083be | ValidatorState | 3 |
| 0x1ad7682 | 0x18344d0..0x1834bcf | Proposal | 7 |
| 0x1b0ac94 | 0x1840660..0x184081d | L1VoteStakes | 2 |
| 0x1c245f5 | 0x1841ea0..0x18421e0 | ActionTracker | 4 |
| 0x1977f34 | 0x184f210..0x184f451 | CValidatorStakes | 3 |
| 0x1a6d66b | 0x1863120..0x18635fa | CValidatorProfile | 6 |
| 0x3246ec1 | 0x2f8c880..0x2f8cc4e | ValidatorState | 3 |
| 0x32f5735 | 0x2fc03c0..0x2fc07c7 | EpochTracker | 5 |
| 0x319a64b | 0x2fea4a0..0x2fea97a | CValidatorProfile | 6 |
| 0x334fa8d | 0x2fead60..0x2feb16a | PendingWithdrawals | 2 |

The compiler instantiates visit_seq with SeqDeserializer over copied u8s
and rmp_serde::decode::Error. For example at 0x1840660 the null or empty
iterator reaches invalid length 0 at 0x1840696. A successful first
decode at 0x18406d9 followed by exhaustion reaches invalid length 1 at
0x1840793 and cleans up the first result. Otherwise the second byte is
zero-extended and converted to f64 at 0x1840755..0x1840761, consistent
with vas then qsf. This is the byte-sequence path only.

## Comparison and limits

Two separate ThinLTO builds of each harness gave identical records and
eight distinct source bodies (7,926 B). Ten disjoint FDEs total 10,142 B,
with 9,179 raw
equal positions, zero fully raw-equal windows and ten relocation-qualified.
The repeated ValidatorState and CValidatorProfile bodies reuse source offsets.
EpochTracker uses the global-vote build. Its CSigner and H160 BTreeSet
specializations both match 0x2fc03c0, including the CFI and LSDA. We
retain both symbols and count only the CSigner candidate. The precise
key type remains unresolved. PendingWithdrawals has first and second
element calls at 0x2feaddf and 0x2feae6e with different targets. The
invalid-length call at 0x2feafe1 takes 1, following the initial successful
queue decode. Its cleanup includes 0x300d740 on the unwind path.

census.json records the ET_REL symbols, all 254 four-byte masks (PC32,
PLT32 or GOTPCREL, addend -4), observed destinations and FDE/LSDA data.
All 9,126 unmasked positions agree. The 90 direct helper references hit
registered complete FDEs, with consistent destinations per symbol within
each cluster. The eleven unwind calls target _Unwind_Resume@plt. The 56 GOT
references resolve to FDEs. Twenty-five Location references identify
serde_core/src/de/value.rs line 1096 column 17. The 36 diagnostic pairs
share vtable shape (size 16, alignment 8, first method 0x5c4f180).
FDE instruction bytes after augmentation and 624 bytes across the compiler
exception-table sections agree verbatim. This excludes CIE/personality and
the relocated addresses themselves.

These are observed bindings. Independent linker placement, full vtable
semantics, helper type arguments, cross-component ownership of vote
trackers, runtime behavior and the complete staking denominator remain
open. No gate change. Next compare the 1,280 B EpochTracker pair at
0x183a3b0 and 0x2fc07d0. The global-vote set of User yielded 1,274 B,
so neither target is counted here.

## Replay

Run at repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and the harness's locked dependencies cached. The binaries
are compiled only. offline.log contains both sets of comparisons. Negative controls
shift the target start, shorten the object, change the first opcode and
omit each relocation mask individually. A preliminary single-object build
without ThinLTO gave 805 B for CValidatorStakes versus 577 B and 670 B for
L1VoteStakes versus 445 B with a reduced set of roots. It was excluded.

```sh
p=research/work-items/RE-008-staking-byte-sequences
h=research/work-items/RE-008-alt-vote-trackers/harness
g=research/work-items/RE-008-alt-global-votes/harness
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_BUILD_JOBS=4
for d in vote repeat; do
  export CARGO_TARGET_DIR=$PWD/work/target-$d
  (cd "$h" && cargo +1.95.0 build --profile release --offline --locked)
  gd=stake
  if [ "$d" = repeat ]; then gd=global-repeat; fi
  (cd "$g" && CARGO_TARGET_DIR="$OLDPWD/work/target-$gd" cargo +1.95.0 build --profile release --offline --locked)
  python3 -B "$p/census.py" "$CARGO_TARGET_DIR/release/deps" "work/target-$gd/release/deps"
done
objdump -d -Mintel --start-address=0x1840660 --stop-address=0x184081d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2fead60 --stop-address=0x2feb16a artifacts/node/115/hl-node
objdump -d --start-address=0x63f0a50 --stop-address=0x63f0a60 artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep _Unwind_Resume
python3 -B -m unittest -v tests.test_alt_state_decoders_115.VoteTrackers tests.test_alt_state_decoders_115.GlobalVotes
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

To regenerate, run `python3 -B "$p/census.py" work/target-vote/release/deps work/target-stake/release/deps --write`,
then `python3 -B "$p/register.py"` and `make catalogue`. The packet adapter
runs register_census_delta and shard_registry on the staking delta so
other inline registrations stay in place.
