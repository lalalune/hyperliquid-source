# RE-012 #3927 signer history, set receiver and placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [outer fold](../RE-012-i3927-gossip-signer-set-fold-543d120/) used
an empty projector and consumed the iterator without adding its keys.
Can a projection with observable results and an actual set union reproduce
the same 387-byte function at 0x543d120?

## Receiver and row limit

The caller saves r15 at rsp+0x70 at 0x5b2abbe. It stores 2 at rsp+0x58,
then passes rsp+0x10 and rsp+0x70 as the iterator and receiver addresses.
The budget is 0x48 bytes into the iterator state. The outer fold saves
rsi in rbx at 0x543d168 and forwards it to the inner fold at 0x543d1d2.
The inner fold loads the pointer from [rsi] at 0x543d2ed. The
[model](main.rs) therefore passes a mutable reference to the set pointer.
The [earlier trace](../RE-012-node115-gossip-signer-set-fold/) records the
two row representations and the independent unsuccessful builds.

[base.rs](base.rs) takes a projection function and extends the set with
all returned keys. Four tests exercise both projected map representations,
wrapped history, descending tree iteration, duplicate signers, zero weights,
preexisting keys and histories shorter than two rows. When the newest
projection is empty, only the immediately preceding checkpoint contributes.
This follows from applying the budget before projection. The callback
models the interface. It does not reconstruct staking policy.

## Placement

The [verifier](verify.py) rebuilds with the outer packet's Rust 1.95.0
options twice. It requires the same object function bytes as that packet,
including zero placeholders. Separate compilation keeps set insertion
behind a function call. An exploratory build putting the insertion directly
in the helper in the same crate gave 395 bytes. The registered build keeps
the 387-byte outer fold and leaves the helper bodies to their own comparisons.

| Field | Object role | Placement constraint |
| --- | --- | --- |
| +91 | weights | Unique RELATIVE slot 0x64e8d08 for registered 0x4224b30 |
| +182 | insert keys | [Owned map fold](../RE-012-i3927-node-runtime-1226-peers/) at 0x543d2b0 |
| +276 | previous tree entry | Registered backward iterator step at 0x514e680 |

Each field uses the bound symbol or slot plus the compiler addend of
minus four, less the field address. The verifier checks all helper extents
and digests, replays the inner comparison and checks the full result
against node #115. [Records](records.json) preserve the unplaced differences
and receiver instructions. Only the three compiler fields change.
The unwind instruction comparison covers 57 bytes after the original
parser strips trailing zero padding. Neither side has an LSDA.

The [window](../../byte-windows/dep-node-runtime-signer-fold.json) follows
the inner fold's rust-core attribution. It adds no first-party functions
and establishes neither a complete linked caller nor component identity.

## Evidence

Change types: non-ui

Test results: Linux x86-64 on d59056ee92d with this change. Eight Rust
tests and 14 Python tests passed across the two fold packets, runtime
function inventory and relocation audit. Wrong destinations, reordered or
missing fields, a wrong addend, nonzero placeholders and truncation fail.

Proof of change: 378 of 387 raw bytes matched before placement, including
all 375 outside the fields. All 387 match after placement.

Runtime logs: [Offline rebuild and behavior tests](offline.log).
Only independent Rust tests ran. The captured node was read as data.

```sh
P=research/work-items/RE-012-i3927-signer-fold-placement
python3 -B "$P/verify.py"
python3 -B -m unittest tests.test_node_runtime_signer_fold_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
