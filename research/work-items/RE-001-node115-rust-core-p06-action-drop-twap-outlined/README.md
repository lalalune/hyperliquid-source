# RE-001 · rust-core part 6: Action drop with the TwapOrder details drop out of line (0x3b61b60)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
addresses are ELF virtual addresses, ends exclusive. Issue 11390.

## Result

One complete node 115 FDE, [0x3b61b60, 0x3b62198), 1,592 bytes, is relocation-qualified against the rustc 1.95.0
post-ThinLTO function `core::ptr::drop_in_place::<node115_alt_trading_action_deserialize::Action>` built by `build.sh`:
1,453 bytes raw-equal, every byte outside the relocation fields equal, and every operand reaches a consistent node 115
target (`census.py`, `offline.log`). Registered in `research/byte-windows/rust-core-p06-action-drop-twap-outlined.json`
as action-wire, as its sibling instance 0x36db930 (RE-005-i3912-action-drop). The part list had it as rust-core because
of address proximity; the code is first-party drop glue of the action enum.

## Observations (from node 115)

* The function subtracts 0x86 from the first qword, takes 0x14 on unsigned underflow (the dataful VoteGlobal arm,
  variant 20) and dispatches 90 arms through the table at 0x7adffc, exactly as 0x36db930 (table 0x79bd44).
* An instruction diff of the two FDEs differs in one arm only: slot 35 (variant 36, `TwapOrder`). 0x36db930 drops the
  `Option<TwapDetailsWire>` at +8 inline (two optional strings); 0x3b61b60 tests the None niche (`i64::MIN + 1`) and
  tail-calls 0x3b62210, an 89-byte out-of-line drop that is already registered.

## Source and build devices

* `probe.sh` is RE-005-i3912-action-drop/build.sh with one more retained address,
  `drop_in_place::<types::TwapDetailsWire>`. That keeps the details drop out of line and gives the 1,592-byte body; the
  unchanged probe gives the 1,624-byte body of 0x36db930 (logged control in `offline.log`). The retained addresses are
  build devices; they make no claim about the node's module boundaries. The payload types are the MIT sources of
  `src/node115-alt-trading-action-deserialize` with the layout edits of RE-005-i3912-action-drop (see its README).
* Unwind tables and the callers are not compared. No gate is requested.

## Reproduce

    research/work-items/RE-001-node115-rust-core-p06-action-drop-twap-outlined/build.sh $TMPDIR/atw
    python3 research/work-items/RE-001-node115-rust-core-p06-action-drop-twap-outlined/census.py --verify --rebuild $TMPDIR/atw/act
