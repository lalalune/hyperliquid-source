# Committed block and transaction pair on node #115

RE-008, #3926. Linux x86-64, target
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only static ELF reads and Python interpretation of data. Only synthetic
Rust tests run natively.

**All 1,013 code bytes match after target-assisted placement. Four
exception-table bytes differ.** No unwind equality or gate change is claimed.

## What the constructor returns

The [inventory](../RE-008-node115-consensus-binary-inventory/README.md)
assigns 0x4faffd0..0x4fb03c5 to consensus. Its text mentions map insertion.
The narrower operation at this address is construction. The mempool
caller at 0x2e16114 calls through slot 0x64e87a8. The constructor returns
two pointers. RAX points at an 872-byte allocation containing two counts,
a 376-byte signed block and an optional 480-byte pair. RDX points at a
40-byte allocation with two counts and a moved vector descriptor. The
caller reads the vector length from RDX+32. This window does not establish
a map write.

The word at signed block offset 24 selects the justification. The quorum
tag 0x8000000000000001 selects the word at +80. The timeout form selects
the word at +160. For selected values a (first block) and b (second block),
the pair includes a clone of the second block and its accompanying
certificate exactly when

```rust
b.saturating_add(1) == a.saturating_add(2)
```

For a below u64::MAX-2 this requires b = a+1. For any of the top three
values of a, both u64::MAX-1 and u64::MAX qualify. The first block is
always cloned on the normal return path. All proof fields are opaque.

## What was compared

[probe.rs](probe.rs) adapts the MIT [block clone layouts](../RE-010-i11390-state-part-clones/README.md).
[rows.rs](rows.rs) models the [40-byte transaction row](../RE-008-node115-consensus-identity-batch-15/README.md).
Compiling its release helper upstream gives a GOT call for the Arc slow
release, as in the [links comparison](../RE-008-node115-consensus-links-drop-bytes/README.md).
The 72-byte proof is declared before the block, and the optional pair is
built lazily. These are source choices, not recovered names or syntax.

The Rust symbol matches 923 bytes raw, including all 917 outside 24
four-byte compiler operands. [verify.py](verify.py) checks the roles,
addends and zero placeholders before using observed node addresses. The
registry retains both object and placed code. It does not count the
callees or establish independent link placement.

The [exception evidence](records.json) compares all 15 call-site entries.
Their ranges and actions agree. The compiled landing offsets for entries
beginning at +908, +945, +970 and +980 use the opposite assignment of
+1001 and +1007. Both destinations call panic_in_cleanup through slot
0x64df4c0. Bytes 62, 74, 80 and 86 of the language-specific data area
differ. The result is `landing-pads` under tools/unwind_compare_115.py.
The optional registry unwind field does not accept that category. The
verifier checks the discrepancy directly and rejects a false equality.
See also the [allocation failure analysis](../RE-005-i3907-serialization-call-bindings/README.md).

## Reproduction

[replay.py](replay.py) follows the constructor and the block clone with
the shared offline interpreter. As in the [commit trace](../RE-008-node115-consensus-multistep-trace/README.md),
the synthetic block inputs use empty collections. The 104 cases cover
13 round pairs, both tags per block and both empty certificate-map forms.
There are 64 inclusions and 40 omissions. Hooks model allocation, copying
and the empty deque clone. Unused payloads and uninitialized tree heights
are excluded. Rust tests separately check nonempty container ownership and
transaction counts. The replay does not exercise allocation failure.

Use Rust 1.95.0 with the Linux x86-64 target. The allocator shim comes
from RE-010-i3924-ad23-liquidate-handlers. The control changes the first
block's increment from two to one.

```sh
p=research/work-items/RE-008-i3926-commit-pair
python3 -B "$p/verify.py" --rebuild --test-model
python3 -B -m unittest discover -s tests -p test_consensus_commit_pair_115.py
```
