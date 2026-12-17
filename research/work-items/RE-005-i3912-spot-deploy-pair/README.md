# RE-005 #3912 · SpotDeployAction and the token pair

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `061ef8a056ddf9a15b0b30efd6130d8d4bc069c4`. Static ELF
VAs, exclusive ends. No node, visor or candidate execution.

## Evidence

[RE-010](../RE-010-alt-action-serializers/README.md) registered all seven
ranges independently in 0f0dcad246 while this analysis was in progress.
This packet adds **zero windows**. It verifies unwind data, separates
the two token-pair paths and checks the JSON formatter assignment.
For each range, the unlinked body hash and all RELA records agree with
that revision. At 0x28c9a60 its 17 drop references name PrettyFormatter.
The compact build here gives the same text with CompactFormatter at
those offsets, and its three formatter helpers match the target outside
relocations. The pretty sizes fail all three comparisons. Both drop
instances resolve to 0x2930150 and the drop alone cannot distinguish them.
See the final lines of offline.log for the exact offsets.

Do the remaining seven tag-27 calls from [the eleven Action
dispatchers](../RE-005-i3912-action-enum-calls/operands.tsv) use the
same token calling convention? Each E8 is checked in its caller FDE.
The two conventions occur in equal-sized writers. Swapping them breaks
fixed bytes and changes the jump table. For example, relative to 0x3b58cc0,
+0xbc adds 8 to r14 and +0x11a copies r14 to rsi. At 0x28c66b0,
+0x10e loads the qword at r14+8 into rsi.

| Call | Writer FDE | Table | LSDA | Raw equal | Equal outside RELA |
| --- | --- | --- | --- | ---: | ---: |
| 0x2bcef6a | 0x28c66b0..0x28c8003 | 0x5fbf14 | 0x240ca0 | 5815/6483 | 5799/5799 |
| 0x2bc9f1a | 0x28c8010..0x28c9a59 | 0x5fbf54 | 0x240e30 | 5945/6729 | 5925/5925 |
| 0x2bd181a | 0x28c9a60..0x28cb4a9 | 0x5fbf94 | 0x24103c | 5943/6729 | 5925/5925 |
| 0x2bcc5ea | 0x28cb4b0..0x28cce03 | 0x5fbfd4 | 0x241248 | 5815/6483 | 5799/5799 |
| 0x36af89a | 0x3b57270..0x3b58cb9 | 0x7adf0c | 0x2f1974 | 6045/6729 | 5929/5929 |
| 0x36b1ffa | 0x3b58cc0..0x3b5a613 | 0x7adf4c | 0x2f1b80 | 5897/6483 | 5803/5803 |
| 0x36b497a | 0x3b5a630..0x3b5bf83 | 0x7adf8c | 0x2f1d10 | 5898/6483 | 5803/5803 |

The four 0x28c writers each make eleven calls to 0x25d4db0 (250 bytes,
token by value). RegisterSpot passes the seven bytes at 0x5ea8db,
`SideMap`, with the pair address to 0x2506f40 (MessagePack) or 0x250b860
(JSON). Each helper calls 0x25d4db0 twice. The three 0x3b5 writers
instead call 0x469a670 (253 bytes, token by reference) eleven times and
call 0x46e0840 or 0x46e05d0 directly for the pair. The two token helpers
match their respective Rust builds outside RELA. No child windows claimed.

## Implementation and comparison

The [RE-010 source and lock](../RE-010-alt-action-serializers/harness)
and [wrapped spec patch](../RE-005-i3912-spot-deploy-rmp/candidate.patch)
are used in disposable directories. The pointer group uses that patch
unchanged. The value group keeps the wrapped spec and restores Token to
vote_global. This alone gives 6472, 6472 and 6713 bytes. Even an explicit
inline(always) on the SideMap serializer left these lengths unchanged
(exploratory build). Adding [a second name](probe.rs) for the same
tuple to a separate tagged enum makes the compiled ContentSerializer
accept the name and length at the call site. This is a code generation
experiment. The identity of any second use in #115 is unknown.

Writer assignment is inferred. The PrettyFormatter drop symbols and
869/595/568-byte newtype, struct and end helpers distinguish both pretty
writers from compact JSON (566/538/267). In MessagePack the two string
calls inside each struct variant writer distinguish named and owned
buffer instances. At 0x2612010 and 0x471cf80 the destinations differ,
at 0x26125a0 and 0x471d460 they coincide. The compiled symbols have this
same pattern. The helper bodies themselves still differ in length.

[Comparison records](comparison.json) give seven separate STT_FUNC
instances across three builds and seven disjoint FDEs. Four unique
[unlinked text bodies](bodies.bin) suffice because instances within each
format family can have equal text and different relocation targets.
The three pointer forms also share text with previous 0x538 writers.
No prior VA is counted again. Zero raw-equal functions, seven qualified,
zero unmatched in this set. 41,358 of 46,119 bytes equal raw, 40,983 of
40,983 outside 1,284 four-byte RELA fields (addend -4). PC32 covers
466 literals and tables, PLT32 and GOTPCREL cover the other 818 fields.
All literals and 112 table slots agree. All destinations are recorded.
Every writer rejects a short extent, a flipped initial opcode, each
individual slot mutation and the same-length opposite convention.

## Reproduce

With Git history including 061ef8a056 and 0f0dcad246, run from the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and GNU binutils 2.42. Cargo +1.95.0, rustc 59807616e, LLVM 22.1.2,
x86_64-unknown-linux-gnu, offline locked release, opt-level 3, ThinLTO,
overflow checks, two codegen units, -C save-temps and five jobs.
The build extracts the pre-change RE-010 crate and harness from 061ef8a056 via git archive.
The compact build instantiates to_vec instead of to_vec_pretty in the
harness. Only compiler-generated symbol suffixes are ignored between builds.

```sh
P=research/work-items/RE-005-i3912-spot-deploy-pair
python3 "$P/check.py"
python3 "$P/check.py" --build work/pair-a --control work/pair-control
python3 "$P/check.py" --build work/pair-b
python3 tools/byte_window_overlaps.py
make verify catalogue-check
python3 -m pytest -q tests/test_byte_window_overlaps.py tests/test_action_wire_i3912_alt_serializers_u{10,16}_115.py
```

## Results and limitations

[Offline log](offline.log) includes decoded CFI comparisons (170 rows
per MessagePack writer, 198 per JSON writer) and raw-equal exception
tables (400 bytes with 64 call sites or 524 with 86). This does not
establish linked .eh_frame identity. The records distinguish local
helper extent mismatches, fixed-byte differences, and external or GOT
references. In particular 0x46e0840 differs at equal length, and the
702-byte 0x2506f40 rebuild is 887 bytes. Child relocation closure,
data and vtable identity, a whole-component denominator and linked image
equivalence remain open. No gate change. Next compare the pair helper's
two allocation and cleanup paths with those of the tuple serializer.
