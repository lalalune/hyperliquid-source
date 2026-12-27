# Staking reader data at 0x5d3f42 and 0x5d3f45 (RE-008, #3928)

These are the two unresolved .rodata entries in
[the staking text audit](../RE-001-i3928-staking-last-texts/).
The Rust identifiers in the
[decoder](../RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs)
become separate three-byte objects in the generated Deserialize code.
The names were already known from node #115. The new evidence is the
complete compiled sections and their four references, not an independent
prediction of their spelling. No new function or identity gate is claimed.

| Key | Section from candidate.o | Node address | RIP-relative LEA addresses |
| --- | --- | --- | --- |
| vas | .rodata.l1v.121 | 0x5d3f42 | 0x1f9b2c0, 0x1f9b7e0 |
| qsf | .rodata.l1v.122 | 0x5d3f45 | 0x1f9b5ff, 0x1f9b837 |

## Method

Use the locked buffered decoder profile and the earlier
[return-slot lifetime experiment](../RE-002-node115-serde-l1-vote-stakes/).
The control and candidate come from one Rust 1.95.0 ThinLTO module.
The candidate delays a lifetime marker. Its function bytes must match
the prior unlinked 3,352-byte object in full, and all 79 compiler field
descriptors must match. The stock reader is longer and is not the input
to this placement.

Follow R_X86_64_PC32 references from the unique StrRead L1VoteStakes
reader to local sections. Keep whole sections with no relocations and
zero symbol offset. Extract the bytes from the object. The target is
read separately. Decode the node's four LEAs in the FDE starting at
0x1f9ad20 and require the two references to each key to give one
address. Check the referenced bytes and both distinct sections.

## Offline Linux x86-64 replay

Use the pinned node artifact as data only. The stored-data checks need
the Python test dependencies. A fresh build also needs Rust 1.95.0,
its bundled LLVM shared library, LLVM C headers, GCC and binutils.
Choose a new build name in work/json5 for each compilation.

```sh
p=research/work-items/RE-008-i3928-vote-stakes-keys
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py tests --only tests/test_staking_vote_stakes_keys_115.py
m=research/work-items/RE-002-node115-serde-l1-vote-stakes
bash "$m/build.sh" staking_keys_1
python3 -B "$p/verify.py" --object work/json5/staking_keys_1/candidate.o
```

The validation host used local LLVM C ABI declarations in place of
missing development headers. The existing lowerer and Rust sources
were unchanged. The older full reader replay rejected this build at
symbol selection because Rust v0 crate disambiguator lengths changed
the mangled backreferences. This focused check uses the reader traits,
whole unlinked body and relocation descriptors instead. It does not
claim a fresh replay of the prior packet's helper or unwind proofs.
