# #3921: maxMarketOrderNtls constructor candidate, collector still open

Agent `bx_wcpz3wf6_agent-1`, Info API Slice C. Target exclusively Linux x86-64
node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `9b586d10f9`. Intended files: this packet only.

## Result and scope

An independently authored Rust model reproduces the complete constructor FDE
`0x2f16100..0x2f16162` (98 bytes): 86 raw-equal bytes, three four-byte relocation
fields, zero differences elsewhere. Both table references resolve to the same
symbol base `0x644428`; the second has addend 44, yielding the end pointer at
`0x644458`. The compiled 48-byte table equals the target, including padding.
The collector symbol maps to `0x2ee6460`. The dispatcher call at `0x29763d4`
reads slot `0x64e6d80`, whose ELF relocation identifies this constructor.
This caller is checked only as attribution evidence outside Slice C.

**Zero newly registered FDEs or bytes. No gate change.** The source collector
is a behavioral model with a different body, not an equivalence proof for
`0x2ee6460`. Normalizing its call displacement cannot establish collector
identity. This packet deliberately does not add a byte-window registry row,
so the constructor-only candidate cannot hide that unresolved dependency.
`records.json` retains the complete unlinked collector bytes and both extents.

## Observations and inference

The existing integration packet
`RE-001-node115-integration-20261217/info-query-links` established the constant
response and division semantics. This work adds a reproducible native Rust
constructor candidate and a bounded iterator-state layout, not a second claim
for that response discovery. The current mapped inventory lists the constructor
as `src_cited` without a registered comparison. The shard was inspected before
work; no registered window is replaced or duplicated.

At stack +8 the constructor initializes seven words: tail-present=1,
tail-start=0, tail-end=1, a byte key (1) with its u64 amount (500000000000),
and begin/end pointers for three `(u8,u64)` rows. The model's `repr(C)` state
expresses those observed offsets. Field names and iterator interpretation are
inferred. The model uses actual Rust allocations and iteration; no assembly,
target addresses, patched instructions or target-derived operand placement
appear in source. `bodies.bin` is the unmodified compiler function section.

A scratch experiment using standard `Copied<slice::Iter>.chain(array::IntoIter)`
produced the same 98-byte extent but initialized the head pointers earlier.
Using `once` instead produced an 80-byte extent. Neither experiment receives
credit; the committed explicit state model is the reproducible candidate.
No claim is made that the target used this nominal Rust type or source text.

The model's collector consumes the head first and then an optional tail,
scaling each amount by 1000000. Its valid-pointer precondition is limited to
live, aligned rows of the indicated extent. Tests cover the four-row result,
empty/exhausted input, an absent tail, repeated collection and field offsets.
Allocation failure, panic/unwind equivalence, arbitrary corrupt pointers,
whole-component data and the collector's code remain unresolved.

## Reproduction and controls

From the repository root:

```sh
python3 research/work-items/RE-015-i3921-info-api-market-constructor-115/verify.py --rebuild --self-test
python3 -m pytest -q research/work-items/RE-015-i3921-info-api-market-constructor-115/test_packet.py
(cd research/work-items/RE-015-i3921-info-api-market-constructor-115 && sha256sum -c MANIFEST.sha256)
```

The verifier always rebuilds; `--rebuild` is accepted for the common packet
interface. Linux x86-64, rustc 1.95.0, edition 2021, opt-level 3, object output;
only std/core dependencies, no Cargo graph. Python uses pyelftools and the
existing selector packet's authenticated ELF/FDE reader. Scratch goes under
ignored `work/`. No captured node runs and no network traffic is needed.

Two separately compiled variants must fail: changing the inline tail amount
and changing the referenced table amount. An operand-byte corruption and
conflicting symbol binding must also fail. All three source tests pass.
Generation and a separate pytest replay independently rebuild the body and
require exact record/body reproduction. `offline.log` preserves the results.

Change type: non-UI, static research and independently authored MIT Rust.
Next question: recover the collector's native iterator implementation and
close its callee/literal dependencies before awarding constructor byte credit.

Repository validation: `make doctor`, `make verify`, the overlap checker,
`make catalogue`, `make catalogue-check`, and `make reproduce` passed.
`make test` was interrupted with exit 130 while running file 8 of 3443;
full-suite success is not claimed. The targeted packet pytest passed.
The catalogue rebuild also refreshed stale baseline statistics unrelated to
this packet; those generated changes are excluded from this packet-only commit.
