# Do both stack cleanups restore a detached URL fragment?

RE-001 / #3906, foundation, vendored-crates:url. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The calls at 0x2aeaa3b and 0x2cb611b pass RSP+0x200 and RSP+0x2a0
respectively. Their callees 0x2abc040 and 0x2c9fc60 both return immediately
on first word 0x8000000000000001. Otherwise they take and clear the
pointer at +24. With a pointer, each moves three words to the stack,
writes 0x8000000000000000 back and calls Url::restore_already_parsed_fragment
at 0x5d02200. Without one, the empty and absent cases skip deallocation.
The remaining case tail-jumps through 0x64df4a0, whose R_X86_64_RELATIVE
entry resolves to 0x635de30.

Reuse the [url 2.5.4 build](../RE-011-i3922-evm-rpc-url-query-drop/README.md)
and its original object and relocation metadata. The open import annotation
belongs to that build. The resolved array records the direct target, GOT
slot and linked destination checked independently here. The upstream exact-copy registry now covers both extents.
This replay checks those entries and claims zero additional bytes.
Both complete FDEs match the Serializer<UrlQuery> drop
object, each 93/101 raw and 93/93 outside two fields. Flipping either
displacement or the first opcode separately invalidates each match.
Static only. The calls do not establish the surrounding application or
query contents. Trace the preceding pair appends to determine those.

Run from the repository root with Capstone and the node #115 FDE index

    python3 research/work-items/RE-001-i3906-query-cleanup-pair/verify.py
