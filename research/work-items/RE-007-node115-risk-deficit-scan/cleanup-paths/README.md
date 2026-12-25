# RE-007 #3916 Risk deficit cleanup paths

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8e361a8225ddcbd62f5a7f7c53051a16aa5b4ba6. Which reserve failure
shares the count-overflow cleanup? The linked-extension packet compared
exception bytes without decoding the call ranges. This comparison covers
the full caller and fold FDE extents and their local landing paths.

## Reproduce

Use linked-extension/README.md in the parent for the locked release build,
path-sensitive hashes and toolchain (rustc 1.95.0, ThinLTO, 13 local CGUs,
LLD 22.1.2). Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33.
From repository root with the two independent links recorded there:

```bash
p=research/work-items/RE-007-node115-risk-deficit-scan
sha256sum -c "$p/linked-extension/MANIFEST.sha256"
python3 -B "$p/cleanup-paths/paths.py" work/mr{24a,25a}/release/recon | cmp - "$p/cleanup-paths/result.json"
```

## Evidence and comparison

Static ELF VAs. No execution of either image. The linked and target bodies
must match their own unmodified linked-extension/layout.json records.
For [0x3d9bdf0,0x3d9c14e) and [0x3914420,0x3914673), the 56 and 32 bytes
through the LSDA type bases at 0x30a774 and 0x2d37b8 match raw. Both use
omitted LPStart, type encoding 0x9b and ULEB128 call-site fields. Compare
all 12 ranges, all 25 call assignments and local paths as function-relative
offsets. No masks. In result.json ranges are [start,end,pad,action] with
exclusive end. A null call record falls outside all ranges. [null,0]
denotes an explicit zero pad. There are three outside, fourteen explicit
zero and eight nonzero pads across the calls.

| Target call | Landing | Calls on the landing path in order |
|---|---|---|
| 0x3d9becf, 0x3d9c0ff | 0x3d9c133 | list drop, resume |
| 0x3d9c028 | 0x3d9c109 | vector drop, list drop, resume |
| 0x3d9c12c, 0x3d9c13b | 0x3d9c148 | panic in cleanup |
| 0x3914520 | 0x391465b | drop at 0x38eeba0, resume |
| 0x391456e | 0x391462c | conditional deallocation, drop at 0x36d2c20, resume |
| 0x391464e | 0x3914655 | panic in cleanup |

Names inferred from linked symbols and bindings in linked-extension and
linked-fold. The second reserve shares the overflow path. The first reserve
also drops the vector. The fold tests r15 at 0x391462f, skipping the
deallocator when zero. Walks follow both branch successors, assuming
nonterminal calls return. The resume and cleanup panic calls are endpoints.

## Controls and limits

Flipping the low bit separately in each LSDA byte makes 83/88 malformed
or changes the range or call map. The final three caller and two fold
bytes have no effect on this parser. Full byte equality still checks them.
The vector drop at 0x3d9c124 and deallocations at 0x39145ed and 0x3914643
have no covering range. No runtime behavior is inferred from those gaps.
Personality behavior, type filters, nested unwinding and actual allocator
behavior remain open. Caller code still differs in four placed bytes and
the fold FDE length still differs. No registry or gate request. Next trace
the three indirect r13 calls through the linked deallocator slot.
