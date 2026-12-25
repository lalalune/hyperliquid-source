# RE-007 #3916 · Risk question-book integer visitors and pair readers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Proof run on base 2c805381113feb492106d1a1f7125d14f4204835 with this change.
Only src/node115-risk-newtype-de and this packet change. The independent
Rust uses the existing locked serde 1.0.229 derive and rmp-serde 1.3.0.
No capture was run.

## Observations

The original RE-007-node115-risk-newtype-de comparison left the field
unconstrained. Separate calls at 0x31722ce, 0x30b2038 and 0x33b0a96
resolve to the Question, Outcome and SettledOutcome thunks. Their name
loads and lengths (8, 7, 14) exclude the length-10 extension branch in
0x2f48380. All three therefore reach the ordinary numeric call at
0x2f48496. RELATIVE at 0x64dfeb0 selects 0x14b7aa0. Its complete
798-byte hash agrees with RE-002-node115-rmp-primitive-link.

The distinguishing input is ff (-1). The marker split at 0x2f48439
sets class e0 and passes the payload in cl at the numeric call. Switch
cell 0x462f34 routes e0 to the sign test at 0x14b7b9e. Negative values
reach 0x14b7d45, sign extension, and the Expected object at 0x63f84c8.
Its +24 RELATIVE entry selects 0x1529cc0, whose load and immediate
give exactly five bytes at 0x94518f, `usize`. The compiled 25-byte
Expected formatter agrees outside its single PC32 field and resolves
to the same string in the local link. Marker cf instead requires
eight bytes, swaps byte order, stores a full word and returns tag 9.
Short data takes tag 1. Signed d3 tests the sign before success.

## Connected callers

The RE-008-alt-state-decoders stand-in has 150 differing bytes in 156
relocation bytes per 2,315-byte FDE. Both target callers first use the
same numeric GOT slot. On success they retain the first word in r13,
check for a second element and invoke the named wrapper. The short
branch passes length 1 to invalid_length at 0x2f7fe90. Extra elements
produce tag 4 with the consumed count 2. Success writes r13 then rax
to stack offsets 0x50 and 0x58 and returns tag 9.

| Pair inferred from these edges | Target interval | Object raw equal | With peer prediction |
| --- | --- | --- | --- |
| (usize, Question) | 0x31aa702..0x31aa7d2 | 205/208 | 208/208 |
| (usize, Outcome) | 0x3296b62..0x3296c32 | 205/208 | 208/208 |

The verifier checks actual .eh_frame starts and ranges against the index.
Each object excerpt starts immediately after the first numeric call
and ends before the common exit jump. The sole PLT32 field at object
+0x690 is checked as S + A - P using the independently named peer
target above and addend -4. Swapping peers fails both comparisons.
All other bytes including branch displacements compare directly.
No target operand is inserted into code. The preceding numeric call is
direct in this build and indirect in the node. The local callers are
2,325 bytes each, ten longer than the target. Disabling LTO in an early
u64 probe gave 2,360 bytes. Neither is a full match. Existing registered
windows overlap these observations. No new byte credit or gate is requested.

## Interpretation and controls

The new src/bin/risk_pairs.rs reconstructs all three fields as usize.
Equal-width positive inputs alone could not select the visitor. The
old u64 control says “expected u64” on ff while all three newtypes and
both positions of both pairs say “expected usize”. This establishes
visitor behavior on AMD64. Original aliases, field meanings, full
error rendering in the captured executable, other architectures,
unwind equivalence and surrounding collection types remain open.
The initial unconditional pair build exposed two deserialize symbols
per affected type to the old verifier. Its manifest also pins main.rs,
Cargo.toml and README.md. The new binary shares the real crate and
lockfile and leaves that historical u64 comparison intact.

make doctor passed. After upstream sync, make verify failed on the
unrelated tracked src/node115-agent-erase-state/nonce.rs (base SHA-256
fcc580f15b077145d91b1aef2180faa50594accd08418463a17c52c5483852ff,
nonce-admission manifest expects 8bfe6ad9d3aa59641d07dbce9c07472cc4a6fe5be9e4ef7d781ce11e84d06140).
The packet and original comparison were checked separately.

## Evidence

Change types: non-ui

Test results: Run from the repository root with the authenticated FDE
index, Python 3, Capstone, pyelftools and rustc 1.95.0. The verifier
prints the locked offline release build and test commands (-j2, ThinLTO,
16 codegen units, overflow checks). Four tests passed including the
existing binary smoke and u64 fixture plus the new diagnostic and
pair tests (maximum, truncated cf, short and excess arrays, field order).
The original verifier retained 3/3 thunks and rejected 12 controls.

```sh
make doctor
make verify
CARGO_BUILD_JOBS=2 python3 research/work-items/RE-007-node115-risk-newtype-de/verify.py --rebuild
p=research/work-items/RE-007-node115-part-risk-40-proof
python3 "$p/verify.py" > work/r40-replay.log
diff -u "$p/offline.log" work/r40-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: verify.py traces the negative path, compares the new
pair excerpts and runs the corrupt-input tests on the actual types.
Runtime logs: offline.log contains the static trace, object hex,
relocations, comparison counts and Rust test results. Full suite and
integration checks are deferred to the coordinator.
