# Two user actions share a boolean field after the chain

Test results: 17 Rust tests per profile. Both tags passed 128/128
interpreted cases each covering map/array, all four chains and both
boolean values. 512/512 successful Rust comparisons, 1024/1024
adapter negatives. The adjacent user-abstraction-selector replay
used here also reproduced unchanged. make verify and make catalogue-check
passed on the synchronized base.

ELF table slots 73 and 76 (words 0xcf and 0xd2) at 0x609700 and
0x60970c lead to calls 0x2bce232 and 0x2bcd360 with distinct
userDexAbstraction and userPortfolioMargin literals. Both call
[0x240d140,0x240d585). Body-relative offsets after the action word
are chain ID 0, nonce 32, user address 40, chain 60 and enabled 61.
The last two switch roles relative to userSetAbstraction, whose
selector is first. At 0x240d378 the last byte is zero extended,
then passed at 0x240d3a8 to [0x226a340,0x226a3b0). The OR at
0x226a359 gives c2/c3 for valid inputs. Rejecting other flags
is an adapter decision. The new Rust test covers all 256 flag bytes
for each tag. before.log shows the first failing tag on base.
Next determine the smaller agentSetAbstraction payload at 0x240e970.

RE-005 #3912, action-wire. Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base 787c809a0f3cf93ac257feabc6ad6587b47aad97. Independent MIT Rust in
src/node115-signed-action-four-field/src/string_record.rs with unchanged component Cargo.lock.

## Reproduce from repository root

```sh
p=research/work-items/RE-005-node115-delayed-action-wire/user-enabled-pair
python3 "$p/compare.py" | diff - "$p/offline.log"
for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Runtime logs: offline.log records tool versions, ELF VA (code file offset
VA minus 4096), FDE bounds, dispatcher prefix, selected arms, full body
and helper bytes, synthetic examples and newline-joined result hashes.
Uses adjacent builder-fee-address and usd-send-withdraw drivers and
string-record-bodies/probe.rs (rustc -O --edition=2021). RE-015 Python
static x86 interpreter receives dispatcher literals, deterministic state
and successful writes. Allocation and copies modeled. No captured execution.

Proof of change: before.log retains first mismatch running the same probe
against base Rust. Each successful interpreter case checks two Rust lengths,
70 and 72, plus four adapter negatives (69 bytes, invalid chain, invalid
field selector and high action bit). Invalid native memory behavior is
unclaimed. tests.log retains both Cargo profiles. No compiled comparison,
masks, full call closure, signing, registration or gate claim.
