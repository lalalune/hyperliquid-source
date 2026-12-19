RE-002-i3929-p12-trading-state-rematch
======================================

Issue #3929, part list vendored-crates-p12.

What this shows
---------------
75 whole #115 functions (45,128 bytes) on part list p12 match the committed harness of
RE-002-node115-trading-state-encoders outside relocation fields. 41,376 of those bytes are raw-equal.
No other packet had registered them, because that packet only keeps functions in its own scope.txt.
A first build found 81. Before this landed, other packets registered 10 of them (fp-staking.json, fp-assets.json),
so the build was repeated against the new registry and only the 71 still free were registered. A later run added
  three layouts (codegen units 4, 12 and 32) and found 4 more (2,444 bytes): two ValidatorState copies (0x276cc30,
  0x51a82f0) and two rmp-serde serialize_field generics (0x282f800, 0x4308c80). Total 75.

- 52 are first-party Serialize bodies (39,690 bytes): EvmContract, UserBalance, EpochState, ValidatorState,
  HashHardQuorum, HardforkHashTracker, DepositStats, FinishedDeposit, ScaledAndRawVlm, AddCrossScaledVlm,
  UserTokenLegState, VaultRelationship, MainAgent, ExtraAgent.
  Components come from that packet's components.json: staking, foundation, assets, evm, bridge, fees, vaults, l1-shared.
- 23 are rmp-serde and serde generics (5,438 bytes, dependency vendored-crates). Their type arguments are not established.
- The windows rest on 27 distinct compiled bodies. 48 windows reuse a body for another #115 copy. Their
  source_kind says so.

Method
------
Nothing in this packet is new source. rebuild.py imports the rebuild.py of RE-002-node115-trading-state-encoders
and uses its harness, its four build layouts (codegen units 16, 10 and 24, plus inline-maps at 16) plus
three more of the same harness (codegen units 4, 12 and 32), its matcher,
its evidence rules and its labels. Only scope.txt differs: it holds the 659 FDEs allocated to vendored-crates-p12.
Evidence: 64 bodies have field-name literals and 11 are library generics of 64 bytes or more outside relocations.
Operands: 182 are checked (string bytes, jump tables) and 817 are only recorded (calls, other data).

Not matched here: the FundingTracker rmp writer (0x276ac10, three copies), the FeeRateMap writer (0x29299e0)
and one copy of UserBalance (0x2d1b220). They have the same shape but different operands.

Reproduce
---------
    python3 research/work-items/RE-002-i3929-p12-trading-state-rematch/rebuild.py
    python3 research/work-items/RE-002-i3929-p12-trading-state-rematch/rebuild.py --build DIR
    python3 -m unittest tests/test_p12_trading_state_rematch_115.py

--build needs rustc 1.95.0 and the vendored crates. It links /tmp/node115-re002-p12-trading-state-rematch
to the checkout while it builds. offline.log has the output of every run.
