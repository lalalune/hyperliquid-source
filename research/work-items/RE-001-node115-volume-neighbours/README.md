# RE-001 #3929 — Trading state serializers near the fee writers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 16a85d6485. Fourteen disjoint FDEs with empty attribution in
RE-001-node115-fde-residual-ledger-s3. Static only. No gate request.

## Observations

Addresses are hexadecimal ELF VAs with exclusive ends. All callers in
the table are FDE starts. census.json records the actual call sites,
surrounding bytes, compiler symbols, source and target body hashes,
target bytes, raw differences, operand bindings and frame programs.

| .text extent | Caller | Distinguishing evidence | Raw equal | Stable equal |
| --- | --- | --- | --- | --- |
| 4127ac0..4127b85 | 46b5700, 46bf3a0 | five variant field calls, write_str then write_uint | 187/197 | 185/185 |
| 44988a0..4498bcb | 449b200, 449b660 | c, p, s to JSON entry writers 4641d80 and 464dea0 | 746/811 | 743/743 |
| 44f8ce0..44f8def | 4481b40 | three field calls, write_str 41c6110 and sequence 416bf00 | 263/271 | 263/263 |
| 44f8df0..44f8ec2 | 4481380 | conditional branch and tail jump to 4177e10 | 194/210 | 194/194 |
| 44fabe0..44fad16 | 449a0b0 | t at 7d0bd8, tail jump to 4497300 | 290/310 | 290/290 |
| 44fcc00..44fcf51 | 449a870 | map and array headers, sequence 415d540, two write_uint calls | 797/849 | 797/797 |
| 44fcf60..44fd058 | 4481380 | bridge2_withdraw_fee at 7d1a3c and write_uint | 232/248 | 232/232 |
| 452a7a0..452a877 | 3c30a70, 3d36b70 | ac omission test, constant at 456700 | 211/215 | 211/211 |
| 4d79060..4d79300 | 5315bd0 | b map, inline t h e keys, three unsigned values | 639/672 | 628/628 |
| 4d79af0..4d79d96 | 5038c70 | o f d keys and newline, JSON panic Locations | 600/678 | 590/590 |
| 4e0f570..4e0f63f | 4d95d10 | tail jump to 5184f50, two reserve calls | 198/207 | 195/195 |
| 4e44e10..4e44ee7 | 55fe4c0, 5679120 | ac omission test, constant at 456700 | 211/215 | 211/211 |
| 5029b40..5029e60 | 508cd00 | iterator 513cba0, newline, comma and newline, opening bracket | 746/800 | 736/736 |
| 5083390..5083479 | 5194cf0, 5195070 | JSON key 510d230 then value 5192a10 | 209/233 | 205/205 |

In the two OrderCore callers (see RE-004-i3908-p02g-order-core-pretty),
449b37a and 449b7da load R at 7d1148 with length one. This ties the
c, p, s entry writes to the relationships field. The enclosing history
writer 4d7a760 loads sots at 459f58 with length four at 4d7a7b1 and
calls 5038c70 at 4d7a803. That loop calls 4d79af0 at 5038f6c. These
outer keys are checked independently of the nested body comparisons.

The 4d79060 chain extends the spot user evidence in
RE-001-node115-fee-volume-writers. In 5aefeb0 the user_states
literal at 93e7c1 leads to 528bf30 then 4d786d0. That writer stores
b at 4d7881e and calls 52ec8f0 at 4d788eb. Both element sites there
call 5315bd0, which calls 4d79060 at 5315d08. The balance keys are
immediate stores at relative b3, 111 and 16b.

The two 215-byte predicates compare the same words using one PC32
reference each to the same 16-byte constant at 456700. The four
little-endian lanes are f6401a, zero, zero and f6401a. The JSON and
MessagePack parents of 452a7a0 load ac at 7ba257 and those of
4e44e10 load ac at 929573. Five direct sites are checked for each.
The latter MessagePack edge also appears in
RE-009-node115-rmp-locus-ctr-ac-root. Its ac subtree describes four
counts, three groups of five counts and two timestamped buckets.
This agrees with AbstractionCounters in the harness, including
the two default timestamp comparisons. The predicates share one
compiled body and source offset, with separate target displacements.

The JSON Location references agree with serde_json/src/ser.rs at
1979:9 (64a1e58), 664:42 (64a1eb8), 2022:9 (648cff8 and 649cec8)
and 2032:9 (648cfe0 and 649ceb0). Build path prefixes differ. The
unreachable literal is at 91c251.

## Inference

The probe reuses the unmodified Rust harness in
RE-002-node115-trading-state-encoders. These rows were selected from
the live residual interval independently of that packet's scope.
The two JSON field sets and the MessagePack balance chain support
Relationships in orderbook, SettledOutcomeSpec in exchange and
UserBalance in assets, following that harness's components.json. The ac predicates belong to exchange
under the same type map.
This assigns the record serializers only. It does not assign their
envelopes or establish all nested types.

The other nine rows are dependency vendored-crates under foundation.
The first is rmp_serde Compound's SerializeStructVariant field, the
six remaining MessagePack generics are its SerializeStruct fields,
and the final two are serde_core collect_seq and serialize_entry.
All type arguments remain unresolved. Matching the generic establishes
the instantiated machine code outside its compiler relocation fields.
A symbol from the probe is insufficient to name the target type.

## Comparison and limits

Two independent output directories agree on all bytes and records.
The probe uses rustc 1.95.0 59807616e, LLVM 22.1.2, release ThinLTO,
checked overflow, 16 units, no extra features, the existing Cargo.lock,
serde 1.0.229, serde_json 1.0.154, rmp 0.8.14 and rmp-serde 1.3.0.
bodies.bin is compiler output for thirteen distinct bodies. The raw
total is 5523/5916 bytes, with 5480/5480 stable bytes. All qualify by
relocation. No body is raw equal. Only 109 four-byte PC32, PLT32 and
GOTPCREL operands with addend -4 are masked. Each destination is
checked separately, including three direct tail jumps and one
conditional branch. Changing each displacement breaks that check.
Changing each stable byte breaks comparison. The CIE and CFA programs
match without LSDA. Shortening each frame fails.

Of 26 distinct direct destinations, 15 also match locally outside
their own relocation fields. The differing source and target lengths
are 3d51450 and 57cfd20 (926 vs 901), 4641d80 (1056 vs 943), 464dea0
(348 vs 221), 416bf00 (660 vs 644), 4177e10 (1062 vs 589), 415d540
(783 vs 767), 4d7ac70 (789 vs 380), 509f0d0 (389 vs 390), 5184f50
(510 vs 549) and 513cba0 (178 vs 316). The memcpy slot is external.
Other GOT entries resolve to FDEs. Transitive helpers, full type
identity, vtables, final data and link placement and whole-ELF unwind
remain open. No helper or caller credit. Multiple matching probe
instantiations count once per target. The enclosing SpotUserState and
PerpUserState still differ. Next isolate their default-map checks and
cleanup paths at 4d786d0 and 4d70b50.

## Reproduce

Repository root on x86_64-unknown-linux-gnu, Python 3.12.3 and Capstone
5.0.7. Use a fresh directory. No captured code runs.

    D=research/work-items/RE-001-node115-volume-neighbours
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/volume-neighbours-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    python3 -m pytest -q tests/test_node115_trading_state_encoders.py tests/test_byte_window_overlaps.py tests/test_register_census_delta.py
    make verify catalogue-check

Initial generation adds --write to the census and --register to the
registration step before make catalogue.
