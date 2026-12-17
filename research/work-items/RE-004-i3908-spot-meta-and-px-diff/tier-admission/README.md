# RE-004 #3908 · Perpetual price checks through the final limit tick

Assets, node #115 Linux x86-64 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c3ac5cf7b8d74b3a00e327a4bf4a1bf343f0242d. Independent MIT Rust,
src/node115-assets/src/perp_notional.rs and perp_notional/tier.rs.
ELF virtual addresses with exclusive ends. Static offline analysis only.

## Reproduce

From checkout root using rustc 1.95.0, Python 3.12, Capstone and GNU
binutils 2.42

```sh
D=research/work-items/RE-004-i3908-spot-meta-and-px-diff/tier-admission
bash "$D/replay.sh" >work/admission.log
cmp work/admission.log "$D/offline.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: The prior portable gate took a supplied limit. The new
check_order_prices path accepts converted grid quantities and the ID column
parallel to the asset universe, derives the weight and resolves the first
tier only after the exposure check. It checks the final limit even on the
zero-lot bypass. The independent caller replay starts from wire units.

Runtime logs: offline.log includes FDE hashes, selected disassembly, original
jump table bytes, compiled helper comparisons, source hashes, output hashes,
regression diff and debug/release results. Test timing and checkout prefix
removed. No captured execution or external address queries.

| Caller FDE start | Five signed offsets relative to | Gate call | Final divisor call |
| --- | --- | --- | --- |
| 0x28946b0 | 0x5fbd74 | 0x2894d54 | 0x2894d8a |
| 0x517a670 | 0x91d1c4 | 0x517ad1b | 0x517ad51 |
| 0x517b760 | 0x91d1ec | 0x517be0b | 0x517be41 |

All three dispatches map plain selectors 0 and 2 to 10, 1 and 3 to 1,
and 4 to rejection 0x85. For example, 0x2894b03 indexes by CL when the
kind byte is 2. Trigger routes take 10 at 0x2894c80 or after the relative
price call at 0x2894ca8. RSI goes to row +32 at 0x2894d3c. Compare the
other two RDI stores at 0x517ad03 and 0x517bdf3. The zero-lot skips at
0x2894c18 and 0x2894c7a converge with gate success at 0x2894d70. The
inclusive 10^15 ceiling and divisor remainder check lead to 0xc8 on
failure. The trigger path uses the same tag with low payload 9 instead
of 0. The portable errors distinguish these reasons.

## Implementation and comparison

See ../tier-native for asset stride, both first-row layouts, address set,
limit bytes and dual gate placement. See ../../RE-007-node115-margin-resolver
for initializer and custom map evidence. The replay rechecks the built-in
ID split at 0x3c4315d, lazy initialization reference and value byte write
at 0x38dfc66. Zero is empty. IDs 1 through 49 use their own byte, including
when shadowed by a custom entry. A custom miss is exceptional. The portable
model reports it explicitly. It never substitutes max_leverage for the ID.

Test results: 30,004 cases, 24,384 with the separately compiled and placed
gate and tier as oracle. All built-in IDs, custom 50 with every byte in
both orders, empty collections, missing 51, normal and special owners,
equality neighbors, opposing rejection priorities, zero lots, and both
market directions. The native fixture supplies the resolved rows for each
ID. The static caller projection derives factors directly from table targets.
The fixed market trigger 100000 yields 110000 bid or 90001 ask with two
size decimals. Boundary and malformed column controls in tests/perp_tier.rs.
36 assets tests pass in each profile after rebase onto 756fe6a30198f36cea22d750f7e79ded182ccd21. The 42,336-case native log replays
exactly. Replaying the previous 9,441-case packet changes the portable
source hash and local executable placement. The complete diff is retained.
All other lines compare exactly including input/output hashes. The prior
packet checks the new linked operands independently on each run.

## Results and limitations

No additional window credit. Account, oracle selection, later band checks,
full native error serialization, custom map construction and panic handling
remain outside this path. Selectors above 4 are rejected defensively with
no native tag inferred. Logical table IDs and owner are supplied by the
caller. Next trace the accepted branch at 0x2894df3 to the band decision.
