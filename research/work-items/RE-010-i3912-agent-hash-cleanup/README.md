# RE-010 · #3912 · Agent struct hash cleanup

Action wire and signing, Linux x86-64 node #115, ELF virtual addresses.
`artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `daf350cc2893dcfd5a2f82b47ffae5f43b70e42b`. Does the different
unwind layout in [the independent Rust build](../RE-010-node115-action-struct-hash/README.md)
change the order of cleanup calls or the exception passed to the unwinder?

## Observations

The Agent FDE spans `0x14ceb60..0x14cef8c`. Its exception table at
`0x1732d8` has 17 call-site ranges. The Rust object has 15. In node
#115 the bytes `4c 89 f7 e8` at +0x3c9 and +0x3fd move the saved
exception pointer from R14 to RDI before calling `_Unwind_Resume` at
`0x63f0a50`. The Rust object jumps from +0x3c9 to +0x3f7 with `eb 2c`
and shares one resume call. The [prior negative record](../RE-010-node115-action-struct-hash/negative.json)
preserves both complete bodies and both exception tables.

[replay_agent.py](replay_agent.py) reads the ELF and the Rust object
record separately. It resolves node calls by their direct destinations,
GOT relocations and imports, and object calls by their compiler relocation
records. No operand is copied from one body to the other. The interpreter
starts at the function entry, takes each injected failure to the landing
pad for the last byte of its call and continues until a terminal helper.
It checks the helper arguments, token contents, result writes and which
exception reaches the unwinder.

| First failure | Observed cleanup before resumption |
| --- | --- |
| Type hash | Free the 120-byte allocation |
| Source cloning or field encoding | Drop token 0, then free the allocation |
| Connection ID allocation or field encoding | Drop token 1, then 0, then free the allocation |
| ABI encoding | Drop the three-element vector |
| Keccak update or finalization | Free the ABI buffer, then drop the vector |
| Token destructor in the return loop | Drop only subsequent elements, then free the allocation |

The two return paths differ in timing. A type hash error copies 24 bytes
and writes tag 1 before freeing token storage. A successful hash writes
tag 0 and 32 output bytes before entering the element drop loop. Those
bytes were already present on every injected failure in that loop.
A second failure in a destructor reaches `panic_in_cleanup` at
`0x1680cab` through `0x64df4c0`.

## Evidence

Change types: non-ui

Test results: Python 3.14.8 on Linux x86-64 at the base above plus
this packet. Two runs agreed on 30 paired traces. Five normal returns,
one returned type error and one initial allocation failure accompany
11 single and 12 double exception cases. All 27 node calls, 26 Rust
calls and 13 call-to-pad edges per body were visited. Redirecting three
calls in each body to other valid pads skipped required cleanup. Replacing
R14 with R15 at each of the three resume argument moves lost the original
exception. All nine changes were rejected.

Proof of change: The differing tables route these cases to the same
helper sequence. The [prior comparison](../RE-010-node115-action-struct-hash/compare_hashes.py)
still reports 53 unequal positions outside relocation fields. No code
window or identity credit is added.

Runtime logs: [Offline traces](validation.txt). Reproduce from the root.

```sh
d=research/work-items/RE-010-i3912-agent-hash-cleanup
uv run --offline --with pyelftools==0.33 python -B "$d/replay_agent.py" > work/agent-cleanup.log
cmp work/agent-cleanup.log "$d/validation.txt"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The test models allocation, field conversion, ABI encoding, hashing and
destructor calls. Failure injection assumes control transfers to the
decoded pad. It does not establish which helpers can throw in production
or execute an unwinder. No captured executable ran. The open code
generation question is what produces two separate resume calls while
preserving the earlier branches and the final drop loop.
