# (User, StakingLink) MessagePack row reader and StakingLink enum reader (foundation part 02)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only. Issue #3906 (foundation). Owner: `foundation`, dependency `vendored-crates` (rmp-serde generic code
instantiated with first-party types, as for the other 473 registered `TupleVisitor` readers).

## Observation

The unchanged harness of [RE-005-i3912-l1map-rmp-visitors-2](../RE-005-i3912-l1map-rmp-visitors-2/README.md), after its
2026-12-19 follow-up that gave `StakingLink` the three #115 variants (`Requested`, `TradingUser`, `StakingUser`), also
compiles five functions that no registry window covered:

| #115 start | Bytes | Raw-equal | Function |
| --- | ---: | ---: | --- |
| 0x1a100a0 | 3,319 | 3,184 | `any_inner` of `TupleVisitor<User, StakingLink>` |
| 0x32075b0 | 3,319 | 3,185 | same, second crate copy |
| 0x4bd7510 | 3,319 | 3,184 | same, third crate copy |
| 0x17b57d0 | 546 | 505 | `deserialize_enum` with the `StakingLink` visitor |
| 0x478f7b0 | 546 | 505 | same, third crate copy |

5 windows, 11,049 B, 10,563 B raw-equal outside relocation fields. Each body is equal to #115 outside the relocation
fields, and `census.py` checks every masked field: direct callees have the compiled size, data referents hold the same
bytes. The three 3,319 B readers were on the foundation part 02 list as a "stand-in tuple family".

Callers in #115 agree with the names: `0x17b57d0` is called from `0x1a10585` (inside the 0x1a100a0 reader);
`0x478f7b0` from `0x4bd79f5` (inside 0x4bd7510) and from the registered `L1Map<User, StakingLink>` visitor 0x596e320.

## Control

`rebuild.sh` builds the harness twice: as committed, and with the earlier four-variant stand-in
(`Requested, Linked, Staker, None`). The stand-in build has no equal body for any of the five starts (`offline.log`).

## Not included

The same build also has bodies equal to three 415 B drop functions (0x302a250, 0x3d0daa0, 0x3f3cf40) under the harness
name `drop_in_place::<misc::ExchangeMisc>`. Their #115 callers are HyperEvm and `Result<CStaking, _>` drop glue, so
the type name is not established; they are left unregistered.

## Replay

```sh
bash research/work-items/RE-005-i3912-staking-link-tuple-p02/rebuild.sh $TMPDIR/rb   # about 10 minutes
python3 research/work-items/RE-005-i3912-staking-link-tuple-p02/census.py --verify
python3 tools/run_tests.py --only tests/test_foundation_stakinglink_tuple_p02_115.py
```

The final link of `family_b_bin` fails on the jemalloc symbols, as in the source packet; the post-ThinLTO objects used
here are written before it. Relocation fields stay masked. No gate changes.
