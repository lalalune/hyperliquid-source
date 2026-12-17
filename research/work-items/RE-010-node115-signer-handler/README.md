# RE-010 · CSigner through the jailing tracker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static ELF only.
This extends the [wrapper evidence](../RE-010-node115-staking-handlers/README.md)
and checks the [prior jailing projection](../RE-008-node115-staking-jailing/README.md)
against the nested calls. Changes concern `src/action-dispatch/src/{lib,accounts,selection,signer}.rs`,
`src/action-dispatch/tests/handler_admission.rs` and the shared implementation at
`src/node115-staking/src/jailing.rs`.

## What the instructions establish

* The switch cell for index 60, internal tag 0xc2, reaches 0x2bdabee.
  The payload starts at action +8. The wrapper calls 0x3c3b2b0 on
  staking state (exchange +0xd88), mode and original address. False
  returns 0x99. The next call passes the exchange clock, original
  address and payload to 0x3c3c260. It tests the result against 0x1a2.
* Payload byte zero checks +0x1e8 before +0x180. A hit on the former
  returns 0x99. A miss on the latter succeeds without writing. A hit
  in the resolved exemption set bypasses both clock checks to 0x3c3cee4.
  Otherwise a strictly later time in +0x1a8 returns 0xa0 with all three
  words at output +4. The next test adds 300.0 seconds (0x458f40)
  to the +0x1c8 entry. Addition failure in 0x3d66200 selects 0x4679d0.
  The signed day, unsigned seconds and unsigned nanos comparisons allow
  equality and reject a later deadline with 0x9f. Success stores the
  current time and removes the address from +0x180.
* Payload byte one supplies a zero date word to 0x3c35a10. An exempt
  signer can be blocked by the additional test at 0x3c35ddd. Otherwise
  the set insertion leaves any existing deadline in place. For a
  nonzero proposed deadline, 0x3c35fa5..0x3c35fc9 selects the later time.
* The remaining constructed variant reads a target at payload +1 and
  a 12-byte time at +0x18. It scans the +0xd0 values, comparing the
  20 bytes at value +0x3c. The exhausted branch through 0x3c3c48c
  exits successfully. The found branch at 0x3c3c552 requires a snapshot
  from +0x48 selected by +0x80. It materializes weights at 0x3c3c585
  and skips a target found at 0x3c3c6d4. The exempt set is produced
  via 0x451d7f0, 0x3dbb170 and 0x3ced0f0. The last helper looks up
  validator keys and emits the signer address from value +0x3c.
* 0x3c3c767 submits target, single signer, time and weights to 0x368fa30
  with the tracker at +0x98. It checks voter membership before insertion.
  For a new target, 0x4353610 counts the pending signer occurrences.
  The unsigned comparison at 0x368ffa4 bypasses insertion above 2,199.
  A previously populated target takes the short branch at 0x368fe2e or
  0x368fe82. The write at 0x36900aa can replace an earlier time for
  the same signer (0x3ce374b..0x3ce3752).
* The tests at 0x369006c and 0x36900c5 surround that write. A new
  result requires false then true. The calls follow 0x36874e0 →
  0x3bcad50 → 0x422e280. Selected weights are checked by 0x43516d0.
  Missing entries are skipped. Overflow in either sum produces false.
  The widened products are compared at 0x422e3e8..0x422e3ee,
  `2 * total < 3 * selected`.
* The sentinel at 0x3c3c77a exits without draining. The other path
  removes the target at 0x3676a30, extracts key 1 and iterates the
  returned map. See both removal helpers and their length decrements
  at 0x3712fd3, 0x3ce6306, 0x37130e3 and 0x3ce65ec. Function 0x3d6f520
  reads vote rows and looks up their weights. Misses loop at 0x3d6f53e
  and 0x3d6f7fb. The output stride is 24 and weight offset is 16.
  The sorted scan saturates both sums and takes the first time whose
  doubled cumulative weight reaches the total, including a tie.

## Interpretation and controls

The Rust model uses one pending vote map per target for this single
tracker key. Nonparticipants enter the quorum denominator only. This
corrects the earlier projection that supplied an absent timestamp for
every nonparticipant, which could block a 5/6 vote. A second round
can extend an existing jail. Tests also cover exact 2/3, a duplicate,
changed weights, missing snapshot, stale keys, u64 sum overflow,
a widened product, the 2,199 boundary, protected and disabled signers,
day rollover, one nanosecond before equality and the maximal instant.

The model accepts the effective mode-specific signer membership, selected
weights, resolved exempt signers and extra self-jail guard as inputs.
The original convenience API uses a combined address and weight projection.
The detached decoder round-trips CE days through the project date encoder
and rejects truncation, unsupported variants and malformed normal timestamps.
Those input errors describe Rust boundary checks. Native invalid enum
handling, leap seconds, snapshot construction, physical tracker/map layout,
diagnostics, pruning, service execution and whole-component equivalence
remain open. The earlier 1,337 versus 1,334 byte wrapper comparison
remains unmatched. No registry or milestone credit is requested.

## Offline checks

The verifier checks the digest and complete FDE decodes with Python
3.14.10 and Capstone 5.0.7. It checks 431 instruction operands or
opcodes, the switch cell, seven relative slot bindings and three data
values against separate mutations. `records.json` retains offsets,
bytes and FDE digests. Rust 1.95.0 receipts show 80 dispatch tests per
profile, strict Clippy, 46 staking tests, 44 exchange tests and ten
serial rebuilt-node integration tests. Only the local Rust implementation
was executed. Checkout prefixes are redacted.

The integration run was blocked by an exact serde 1.0.228 constraint
in concurrent arm 53 work. The rebuilt node uses its existing vendored
1.0.229 patch. See `hl-node-meta.log`. A compatible lower bound in
`src/action-dispatch/Cargo.toml` allowed Cargo to retain both versions
in their respective locked builds. Cargo regenerated the dependent
exchange and hl-node lock entries offline.

```sh
e=research/work-items/RE-010-node115-signer-handler
python3 -B "$e/verify.py"
python3 -B -m unittest -v tests.test_node115_staking_jailing tests.test_staking_closure_115
for crate in action-dispatch node115-staking exchange; do
  cargo test --offline --locked --manifest-path "src/$crate/Cargo.toml"
done
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --release
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
