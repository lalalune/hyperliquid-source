# RE-001 · Embedded member cleanup at 0x5d5b3c5

Linux x86-64 node 115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of the 279-byte FDE 0x5d5b3a0..0x5d5b4b7. Does the
member at +0x110 have its own null test?

At 0x5d5b3b7 the conditional branch skips **only** the release at
0x5d5b3b9. Its taken edge and the call's fall-through meet at
0x5d5b3be. That instruction computes the address of the embedded
member, followed by a direct call to 0x60d5170 and then the load of
the list head at +0xe8. There is no second conditional branch.

The input-shape checks in #8814 at `0cdaac503eb46e3f688b803c70ce5afbbe95346b`
passed the earlier verifier. Its empty-holder spot check required
`memset` first. The independent trace comparison failed on an empty
holder because that spot check omitted the call. After fixing the model,
the old check failed with `model spot check failed: empty holder buffer phase`.
Require the observed target and offset before the original buffer phase.
The previous instruction excerpts, consumer count and relocation checks
are unchanged.

The Python model keeps the exact Boolean input for compatibility.
Neither value can suppress the call. The caller does not establish
callee effects, type names, or allocation ownership. The model records
calls assuming normal returns. No code placement credit is claimed.

Run from the repository root with the existing verified #115 artifact
and the repository's `work/hl-node-115.bin` link.

```sh
python3 -B research/work-items/RE-001-node115-holder-embedded-call/verify.py
PYTHONPATH=.:tools python3 -B research/work-items/RE-001-object-destructor-5b3a0-115/verify.py
```

The independent verifier checks the FDE and instruction edges, changes
each of the 36 relevant bytes in turn, and checks both predecessors and
both flag values for list lengths 0 through 16. See [offline.log](offline.log).
