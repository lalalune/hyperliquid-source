# RE-002 node #115: FinishedDeposit MessagePack writer (p11)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and a Rust rebuild; nothing from the node is executed. No gate change.

## Result

One complete .text FDE, 0x5afdf40 (403 B), equal in every byte outside its relocation fields to the compiled
`<FinishedDeposit as Serialize>::serialize` over rmp-serde 1.3.0 (352/403 raw-equal; 3 literal operands checked;
direct calls land on FDE starts: 2 with the compiled callee's length, 6 with another). NEW window: the extent was not
registered on main when this packet was written (checked after `git fetch`; `overlaps.py` prints nothing).
It was on the vendored-crates-lead part list; it came out of the build of RE-002-node115-p11-relationships-field.

## Observations

* The single caller (call at 0x52bf1ca) is 0x52bee20 (2,320 B, registered by RE-002-i3929-rmp-seq-layouts as an rmp-serde
  sequence/map writer over layout stand-ins). The harness reaches FinishedDeposit through
  `all::<L1Map<EthEventId, FinishedDeposit>>()`.
* The body writes three fields (u: User through `serialize_newtype_struct`, s: u64 through rmp `write_uint`,
  t: Time through `serialize_newtype_struct`), as a map with keys when the struct-map flag is set, else as an array.

## Source

`rebuild.py` builds the frozen type library `research/work-items/RE-002-node115-p11-relationships-field/harness` (a copy of
the RE-002-node115-trading-state-encoders harness as of 14735f5a6e, digest pinned) with the same one-line patch and
settings as that packet (16 codegen units, ThinLTO). Type and field names come from that library, which takes them from
the target's decoders; they are not independent evidence. Component `bridge` follows its components.json.

## Matched but not registered

The same build matches two more unregistered FDEs outside relocation fields: 0x5afdc80 (690 B, also compiled
`FinishedDeposit::serialize`, for another serializer) and 0x36c7110 (960 B, compiled `ValidatorState::serialize`). In
both none of the literal operands can be checked by this script (their referents are not separate data symbols), so
their identity would rest on code bytes and callee positions alone. They are left out and stay on their part lists.

## Reproduce

```
python3 research/work-items/RE-002-node115-p11-trading-state-extra/rebuild.py
python3 research/work-items/RE-002-node115-p11-trading-state-extra/rebuild.py --build NEW_EMPTY_DIR
python3 tools/run_tests.py --only tests/test_p11_trading_state_extra_115.py
```

The build uses the fixed directory `/tmp/node115-p11-trading-state-extra` (removed afterwards); see the relationships
packet for why. [offline.log](offline.log) has the commands and outputs behind every number here.
