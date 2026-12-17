# RE-011 · #3917 · Bridge2 buffered deposit and withdrawal votes

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fb902e17b6`. The two entries below were unregistered. All addresses are
ELF virtual addresses. The original operands remain blank in both Rust objects.

| Bridge2 field | FDE (end exclusive) | Named keys | Fixed bytes | RELA bytes |
| --- | --- | --- | ---: | ---: |
| eth_id_to_deposit_votes | 0x29200f0..0x2920314 | user, usd | 516 | 32 |
| withdrawal_signatures | 0x2922710..0x2922943 | destination, usd | 531 | 32 |

## Observations

The state writer at 0x291e600 references the deposit key at 0x5fe820
and calls 0x28a9370. The withdrawal path goes through 0x293e660,
which references 0x5fe856 and tail jumps to 0x28a8ea0. Both paths go
through a sequence collector and a quorum state writer. The two
quorum writers call these FDEs at 0x28a57cc and 0x28a1b5c respectively.
A second call to each comes from the tuple writers at 0x228b780 and
0x228ed40. [records.json](records.json) pins all eleven edges.

The registry label at 0x28a1a40 says UserUsd. Its callee writes length
11 at 0x2922768 and stores the overlapping strings `destinat` and `tion`
at offsets 0 and 7. Only the deposit writer emits `user` (0x2920160).
Both read the address at +8 and the unsigned amount at +0. The flag at
serializer +27 selects the 0x82 map or 0x92 array.

Each object has one GOTPCREL for the address hex encoder. The exact
.got slot 0x64e4d08 resolves via R_X86_64_RELATIVE to impl-serde
to_hex_raw at 0x2eabb50. The seven PLT32 fields reach rmp write_str
0x25e8bf0, write_uint 0x25e9f10 and five rust-alloc reserve calls to
0x231e050. These are dependency entries. Neither helper credit nor
placed operands contribute to the two first-party comparisons.

## Interpretation and limits

The inferred types use Serde derive, rmp-serde 1.3.0 and the repository's
rmp 0.8.15. The registered rmp helper names cite 0.8.14. This comparison
does not establish the original dependency versions. The independent
hex helper models the fixed-width call contract. Its body and trimming
mode are outside scope. Only the two owned-buffer serializers are claimed.
The tuple writers and sequence collectors remain separate comparisons.
No change to the whole-component denominator or identity gate.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, pyelftools 0.33, Capstone 5.0.7.
Two clean offline ThinLTO builds with overflow checks and 16 codegen units
agree. Two probe tests check offsets and twenty encodings. The bridge
crate passed 138 tests and the closure suite passed two.

Proof of change: The verifier checks the decoded FDEs, unique registration,
dependency hashes, caller sites and the complete unmodified object sections.
All 64 raw differences are recorded. The 32 rejected controls cover
ordinary bytes, every relocation, a substituted GOT helper, swapped
serializers and all eleven call or jump edges.

Runtime logs: [offline.log](offline.log) includes the before and after
overlap counts and test outputs. The captured executable was never run.

```sh
d=research/work-items/RE-011-i3917-bridge-buffered-votes
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
python3 -m unittest tests.test_bridge_closure_115 -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
