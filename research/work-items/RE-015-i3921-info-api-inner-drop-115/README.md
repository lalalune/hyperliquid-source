# RE-015 / #3921 / Drop slot for inner queries without owned cleanup

Agent `bx_f8vypmgd_agent-4`, Slice B. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses. Which inner requests share the
empty destructor, and what distinguishes it from the string cleanup paths?

## Observations

The full FDE `0x29ec2e0..0x29ec2e1` is one return instruction. The
registry had no entry at this address. Three independent Rust harness
builds emit the same one-byte function section with no relocations.
One raw-equal FDE receives credit. There are no masks, data operands,
callee substitutions, jump tables or placed bytes.

The target's RELATIVE relocations identify 42 slots pointing at this
function. Each has a distinct poll pointer at +24. The 16 intervening
bytes encode size and alignment. The verifier follows the two R_X86_64_64
relocations in each corresponding Rust vtable to the actual compiler
sections, with zero addends. The poll symbols and unlinked section hashes
come from the Wave 6, 8 and 9 census records. The verifier also checks
each recorded node poll digest over its complete FDE.

| Size | Alignment | Vtables |
| ---: | ---: | ---: |
| 32 | 8 | 15 |
| 40 | 8 | 3 |
| 48 | 8 | 23 |
| 72 | 8 | 1 |

A bounded disassembly of the outer polls and two metadata paths finds
43 RIP-relative LEAs covering all 42 tables. In particular `0x29780bd`
and `0x2a6a6bd` both address `0x6442ba0`, which pairs the empty drop
with poll `0x29780e0`. The eleven other slots among the 53 tables from
`0x6442720` through `0x6442da0` point to the longer drops at
`0x29e1380` (5), `0x29e1d20` (1) and `0x29efbf0` (5).

## Inference and limits

The tables support a shared inner future with no in-place cleanup. The
box can still require deallocation by its owner. A 32-byte frame alone
does not determine the drop. The [owned String control](control.rs)
produces the same size and alignment but a 30-byte drop with relocations.

Only 27 of 36 emitted poll witnesses are selected by the prior census.
Several node polls share a model. These associations test drop ownership
and layout only. They do not prove one-to-one poll identity, equivalent
poll callees, source types or whole-vtable identity. No poll, caller or
other drop receives new credit. The denominator and identity remain open.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, GNU objdump 2.42, rustc 1.95.0, edition 2021,
  opt-level 3, overflow checks, PIE and one codegen unit. The verifier
  rebuilds the Stream F sources from `c7438d2ce4`, `8c6b5e5015` and
  `b3d95852f6`. No captured program runs.
- Proof of change: [records.json](records.json) includes the complete raw
  comparison, source digests, vtable partition, caller hashes, poll
  witnesses and failed control. [bodies.bin](bodies.bin) is the
  unlinked Rust section.
- Runtime logs: [offline.log](offline.log) records the rebuild, seven
  rejected mutations, compiled control and pytest.

~~~sh
python3 $d/verify.py --rebuild --self-test
python3 -m pytest -q tests/test_info_api_inner_drop_115.py
(cd $d && sha256sum -c MANIFEST.sha256)
~~~
