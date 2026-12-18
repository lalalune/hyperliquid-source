# RE-004 #3913 · How does MessagePack decode a FeeTrial?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree c63211e846. Static analysis only. One dependency
specialization qualifies after relocation. No helper, twin, first-party
or gate credit.

## Evidence

The [earlier numeric reader study](../RE-002-node115-rmp-fee-position-numbers/)
had a 5636-byte candidate for the 5212-byte caller. The present build
reproduces the full interval [0x19f23f0, 0x19f384c) in ELF virtual
addresses. FDE 0x1099c90 gives the extent. Decoding covers 1127
instructions. The direct E8 caller scan finds only 0x22a3100, with
a call at 0x22a31b6. Indirect and tail callers remain open.

The two numeric dispatch calls at +0xa6 and +0x227 use GOT slots
0x64e34b0 and 0x64e34b8. RELATIVE relocations point to 0x342c8a0
for the record visitor and 0x345e880 for the field visitor. At +0x155
the unknown-value branch calls 0x19ccaf0 with edx set to 1.
Rmp-serde's any_inner takes this argument when decoding IgnoredAny.
The probe exposes a second use with deserialize_seq, which passes
false. The extra skip entry supplies compiler context only.

The four dispatch tables start at 0x51259c, 0x512920, 0x512968 and
0x512cec. For each of the 472 object PC32 entries the verifier evaluates
S + A - P and checks the signed offset in the ELF. Adding it to that
table's base must reach an instruction boundary in the function.
There are 46 distinct targets. Code references use addends -4, 896,
968 and 1868 against a single section symbol.

The calls at +0x274, +0x7cb and +0x885 use the 15-byte FeeRateMapSerde
name at 0x5f70d5 and go to 0x17c4630. The Date calls at +0x828 and
+0xcdd use 0x459fd0 and go to 0x17e3120. The message at 0x5c9597
identifies a three-element FeeTrial. Duplicate keys b, n and e use
0x5c8990, 0x5c8992 and 0x5c8d25. The missing-field path selects e.
The model infers two defaulted four-rate arrays and a required date.
The business meaning of each lane remains open.

## Numeric readers

[Additional comparison](numbers.json) and [log](numbers.log). At
0x342c8a0 and 0x345e880 the probe gives 713 and 705 bytes. All agree
after placing 16 and 11 fields respectively. Both readers refer to
the short-read structure at 0x64622f0 and message at 0x7930c4.
At 0x77d2a0 and 0x786660 the two 33-entry PC32 tables agree and
every destination is an instruction boundary. The verifier rejects
11,344 individual bit changes to the two readers.

The 23 direct visit calls reach 20 distinct methods. Each matches
its Rust witness outside five fields. The [prior visitor comparison](../RE-002-node115-serde-fee-position-visitors/)
also examines record visitor copies. No visitor gets new credit here.

## Implementation and comparison

[Independent Rust](model.rs) uses the array conversion from
[optional-state](../RE-004-fees-optional-state/). The rlib boundary
retains both indirect numeric calls. A single binary with the skip
entry gave 5210 bytes with direct calls instead. Without skip it gave
5205 bytes. An explicit repeated-zero default also recovers the order
of the SIMD mask instructions that differed with derived Default.

Taking the address of invalid_length in the model library retains
its result-pointer return and the associated rbx save and restore.
Without that use the body measures 82 bytes. With it, all 93 bytes
at 0x17fbb40 agree after binding the GOT slot 0x64df6c8, Expected
display at 0x2d49fb0, the format at 0x44a7ff and custom at 0x18be120.
The extra static is build context only.

Two builds agree. The selected window has 4908/5212 raw equal bytes
and 4896/4896 equal outside fields. Applying 38 PC32, 26 PLT32 and
15 GOTPCREL placements gives 5212/5212. The replay verifies the CFI,
personality slot, 68-byte LSDA at 0x1b1aa4, short-read data, sequence
message, Expected method slot and panic locations. The decode.rs
lines and columns agree while path strings differ.

[Raw object body](bodies.bin), [target, placements, unwind, dispatch
and helper comparisons](census.json), [offline comparison](offline.log)
and [build and model controls](build.log). The verifier rejects 41696
single-bit changes, 79 shifted destinations, two extent shifts and
14 corruptions of tables, literals, GOT entries or LSDA. Three Rust
tests cover null, defaults, unknown keys, lane order, every proper
prefix of two inputs, invalid widths, duplicate and missing keys,
and leap years. Only the independent tests execute.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5 and GNU nm.
The [build](build.sh) uses the existing locked TokenInfo harness
with serde 1.0.229, rmp-serde 1.3.0, chrono 0.4.38 and jemalloc,
-O, overflow checks, 16 codegen units and ThinLTO. The original
build flags and crate graph are unknown. From repository root run

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-trial-reader
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
python3 "$p/numbers.py" | diff -u "$p/numbers.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate the raw comparison with `python3 "$p/census.py" --write` and
`python3 "$p/numbers.py" --write`.

## Remaining gaps

The scan over indexed starts with space before the next start finds
two more full FDEs matching outside the fields. At 0x31d8560 and
0x48c18d0 the corresponding IgnoredAny targets are 0x31d5e50 and
0x4a47c50. Neither copy is registered. Fourteen supporting functions
agree outside 151 unplaced object fields. Another 100 fields in the
20 numeric visitor methods remain unplaced. Next bind those methods
to their Expected tables. Whole ELF identity, recursive data and
helper closure, and the fees denominator remain open.
