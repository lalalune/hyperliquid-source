# RE-005 · Outcome deployment and validator L1 votes

Target Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`.
The question is whether validator votes and deployments sign the
same representation of each outcome operation.

## Findings

In the [0x2bce570 table](../RE-010-action-serialize-tag-dispatch-115/arms.tsv),
arm 0x2bcff25 calls 0x2912e50 for action 21. Arm 0x2bd0dff calls
0x2900770 for action 90. In the latter the venue string starts at
payload offset 0 and the operation at 24. The call at 0x290087d
enters 0x2902a60. Its table at 0x5fd2b0 uses 13 signed relative
offsets. An ordinary first string selects registerTemplateGroup
(index 8), otherwise the first word with bit 63 removed selects
the operation. Operation names remain in a one-key map in both modes.

At 0x2912e7d the unsigned comparison sends words through 2^63 + 12
to entry 5 of the seven-element table at 0x5fd4a0. Larger values
select by subtracting 2^63 + 13. The O arm passes the payload
to 0x261cb60 at 0x2913343. On each of the 13 operation paths
the probe observes the same 0x2902a60 table target. See
[selectors.tsv](selectors.tsv) for both tables and the emitted names.
The remaining vote keys carry a string (D), address and bool (Q),
string and address (C), string and bool (P and G) or a record (E).
E contains a u64 and four addresses. The outer two-key map and the
two-item tuples keep their shapes even in array mode. In the O branch
the first struct can occur after a sequence header in setSubDeployers.
For an empty sequence the map and compact bodies are identical.

Offsets below are decimal relative to the indicated inner records.

* 0x29000d0 reads a question number at 48 and passes the tree at 56
  to 0x2271480. An initial contiguous-vector hypothesis yielded no
  settlements. At 0x238a36b the iterator reads a u16 count at 0x692.
  0x238a501 multiplies the position by 152 and adds the eight-byte
  header. Each settlement has six strings and a u64 outcome at 144.
  The probes cover empty storage and leaves through 11 elements.
* At 0x2900e69 the template role starts at 104. Ordinary strings give
  two side names for standaloneOutcome, 2^63 gives the string question
  and 2^63 + 1 gives a questionOutcome with parent at 112. The hint
  list at 72 uses 32-byte records with a tag at 24. Observed tags 0
  through 6 produce dateTime, date, string, shortString, hlPerp, uInt
  and uDecimal. An exploratory tag 7 stopped at 0x25d758e.
* The keyword value pairs in instances have stride 48. Named outcome
  instances have stride 56 and omit the fee. The probe starts nonempty
  rings at the last slot so the result verifies logical traversal order.
* The sub-deployer writer at 0x226fb50 steps by 22 bytes. Allowed is
  at 0, permission at 1, address at 2. Tags 0 through 4 include
  settleQuestion. The operation key is settleQuestion2. Out-of-range
  native tags are outside the supported input model.

## Results

[outcomes.py](outcomes.py) constructs 256 synthetic actions. All 104
pairs of operations match after removing the different outer wrappers.
[records.tsv](records.tsv) retains the two wires and 512 digests.
The 1024 serializer calls cover both struct modes and both data flags.
For direct and payload calls at 0x36c2050 and 0x36c3180 the static
[signing model](../RE-005-node115-action-signing/verify.py) checks the
named preimage, nonce 0x0123456789abcdef and absent vault byte.
The payload path prepends the three-element header and prefixed hex
addresses with bytes 21–40 and 41–60. Selector 3 and no expiry are
used. Recovery is simulated at 0x1536a90. No target process, signing
keys or network were used.

`src/action-wire/src/user/nested.rs` and `user/nested/outcome.rs` cover
the observed shapes. `tests/deployment_wire.rs` checks decoded values,
nested roles, exact bytes, digests, damaged keys, counts, all proper
prefixes and trailing bytes. Signed envelope and multisig tests include
both conversions. The API accepts settlement and keyword sequences in
writer order. Eligibility, storage beyond the leaf probes, meanings of
the short vote keys, native parser failures and byte identity remain open.

Run from the root to compare both tables. Only use `--write` for
regeneration. See [validation.txt](validation.txt) for offline results.

```sh
python3 -B research/work-items/RE-005-node115-outcome-wire/outcomes.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
