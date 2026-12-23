# RE-010 #3924 · Empty display names in the recording and timed handlers

**One new action-dispatch comparison.** Can the Rust hybrid map explain the complete
erase function shared by the two upper display-name handlers, including cleanup?
The full 823-byte function agrees outside nine compiler relocations.

Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting checkout `ad09a43daae7968257e53642b9a83bf38569deaf`. The shared checkout
advanced to `7e3a3e2f96ee21726add273531791fe1555c8eb8` during work. The base map,
allocator driver and display comparison inputs were unchanged. The latter
registry's root and 947 shards, read one at a time, have zero #115 intervals
intersecting [0x4ddd750,0x4ddda87). No inferred catalogue seeds were available.
Live PR counts were unavailable offline. No submission or registry edit.

## Evidence

Change types: non-ui

Test results: Linux x86-64 offline replay passed, including two fresh builds,
five authored Rust tests (two new), an unequal-extent control and 826 rejected
mutations. The coordinator handles repository-wide checks.

Proof of change: The [existing display comparison](../RE-010-node115-m-action-dispatch-a/)
already resolves the issue's 0x2c76380 lead. Rechecking the retained compiler
bytes gives 822/860 raw, no differences outside ten fields. Its call at
0x2c76413 reaches 0x2dcd870. The two copies instead reach the previously
unregistered 0x4ddd750. [records.json](records.json) includes the full unplaced
Rust and original bytes, differences, destination checks and extent control.
[target.tsv](target.tsv) decodes the entire new function.

Runtime logs: [validation.log](validation.log) captures the digest and offline replay.

All addresses are ELF VAs before load bias. The verifier checks .text mapping
(file offset VA minus 0x1000), actual PC-relative FDE headers, complete decoding
and local jump boundaries. In both caller FDEs the zero-length branch at +0x21
reaches +0x86. RDI receives the stack result pointer, RSI the map and RDX retains
the key address. These are selected xrefs.

| Caller | Map offset | Call | Target |
|---|---:|---|---|
| 0x560d4f0 recording | 0x4af8 | 0x560d583 | 0x4ddd750 |
| 0x560d850 timed | 0x3f88 | 0x560d8e3 | 0x4ddd750 |

The FDE at 0x12fa728 spans [0x4ddd750,0x4ddda87). A high-bit-only first word
selects the tree at map+8. After the call at 0x4ddd789, the code reloads count
at +24 and compares with 32 at 0x4ddd798 before testing any returned value.
A small tree is collected into a deque even after a miss. A compact miss at
0x4ddd81c returns the absence marker. A hit takes the descriptor at offset
24 of a 48-byte row, shifts the shorter side and decrements count.
Cleanup restores the collected rows and conditionally releases the old value.

## Implementation and comparison

[rows.rs](rows.rs) specializes the MIT [base model](../../../src/node115-base/src/l1_map.rs)
with a separate non-inlined tree operation and an inlined size check. A 20-byte
key, String and Option<String> are compatible layout hypotheses. UTF-8, nominal
types and original compiler settings remain unknown. Tests check hits and misses
around 31/32 after removal, last-byte key order, wrapped shifts in both directions
and allocation transfer. They run against Rust only.

Two 8-codegen-unit builds agree on the complete STT_FUNC, relocations, FDE and
exception table. The 16-unit control gives 807 bytes with a combined cleanup
test. Its untrimmed section is retained separately. An exploratory direct
base-map build inlined the tree search and yielded 1,175 bytes.

| Selected FDEs | Raw equal functions | Relocation-qualified only | Unmatched | Raw bytes | Outside fields |
|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 1 | 0 | 793/823 | 787/787 |

Only the following four-byte compiler fields are excluded, each with addend
−4. The verifier checks every signed displacement against the listed observed
destination. Addresses are measured from #115. No placement prediction or
machine-code patching is used.

| Offset | Kind | Rust interpretation | Destination |
|---|---|---|---|
| 0x3a | PLT32 | tree removal | 0x51d7a30 |
| 0xc4 | PLT32 | deque binary search | 0x57f6200 |
| 0x172 | PLT32 | collect owned rows | 0x5b7cf50 |
| 0x1ea, 0x23e | PLT32 | dying_next | 0x51dcf80 |
| 0x205, 0x32b | GOTPCREL | release slot | 0x64df4a0 → 0x635de30 |
| 0x28b | PLT32 | wrap_copy | 0x580fcf0 |
| 0x333 | PLT32 | _Unwind_Resume PLT | 0x63f0a50 → slot 0x64ee178 |

The first release uses R13 at 0x4ddd984. The FDE program and length match
excluding only CIE reference, PC and LSDA pointer. All 40 LSDA section bytes
match at 0x379540. Each single low-bit flip in the 823 bytes, truncation,
extension and redirecting the tree call to the valid search FDE fails the
comparison independently of artifact hashing.

## Reproduce

At repository root with Python 3.14.10, Capstone 5.0.7, GNU readelf 2.47 and
rustc 1.95.0 (59807616e, LLVM 22.1.2), run

```sh
p=research/work-items/RE-010-node115-i3924-pair-a
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py"
```

Initial capture used the same verifier with `--record`. Ordinary replay checks
retained records. Builds run serially on one CPU with temporary files under
`work/i3924-pair-a/`. The verifier gives exact rustc flags for two rlibs,
using the existing MIT [compile-only allocator driver](../RE-001-node115-l1map-payload-inserts/driver.rs)
and sysroot. No Cargo graph, executable node, network or target execution.

## Results and limitations

Supporting bodies receive no credit. Search, dying_next and wrap_copy match
outside their fields. The 705-byte collector has 218 non-field differences.
The tree operation is 331 versus 501 bytes. Recursive bindings, allocator,
personality, linked layout, runtime behavior and component identity remain
open. No gate requested. Next compare a tree removal build that inlines the
occupied-entry operation while retaining the call at 0x51d7b38 to 0x4d348f0.
