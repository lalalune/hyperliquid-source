# RE-001 #3906 and RE-002 #11364 · Five SmallMap readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 3f3a574ab5c. Static disassembly and offline Rust compilation.
No captured executable or probe was run.

## Which of the two wrapped string readers did we rebuild?

One compiled visitor accounts for both MessagePack readers. They have the
same 983 bytes before placement, the same 20 field offsets and the same
unwind record. Decoding from each caller's FDE start identifies two
different destinations. Reapplying their respective placements reproduces
both complete bodies. Two destinations differ.

* At +0x182, slots 0x64e6528 and 0x64e6670 both point to 0x43bc3d0.
  Its instruction at +0x2c sets the row size to 48 bytes.
* At +0x1d9, the readers call 0x2dacee0 and 0x2da67e0 respectively.
  The [earlier constructor comparison](../RE-001-node115-text-builders-2dacee0/)
  and [frame records](../RE-002-i11364-unwind-sweep-foundation-padding/)
  cover those two functions. The [original option probe](../RE-001-foundation-option-string/)
  selected the first family. Its negative result for the second family
  under the first placement still holds. Coin is a layout representative.
  The original inner Rust name remains unknown.

| #115 start | Caller and call PC | Probe | Bytes | Constructor | Row bytes |
|---|---|---|---:|---|---:|
| 0x278aeb0 | 0x1c00700 / 0x1c00835 | Wrapped string, MessagePack | 983 | 0x2dacee0 | 48 |
| 0x27a3a60 | 0x2d5c5d0 / 0x2d5c805 | Perp to Annotation, JSON | 699 | 0x2dae0d0 | 120 |
| 0x27b7180 | 0x1923450 / 0x1923585 | Spot to optional Range, MessagePack | 1,028 | 0x2da7d40 | 40 |
| 0x27b79b0 | 0x1a0d880 / 0x1a0d9b5 | Wrapped string, MessagePack | 983 | 0x2da67e0 | 48 |
| 0x27be710 | 0x2d88950 / 0x2d88b85 | Spot to optional Range, JSON | 768 | 0x2da7d40 | 40 |

The [combined probe](../RE-001-foundation-annotation-json/) includes the
[range model](../RE-001-foundation-spot-range/). Both Range visitors use
the same growth slot at 0x64e6930 and the same constructor. The MessagePack
visitor references the 27-byte short-read message via 0x641ccb0. The JSON
visitor references read.rs at 570:9. The build uses vendored serde_json
1.0.152 with its source path remapped as in the [literal comparison](../RE-001-i3906-foundation-map-reader-operands/).
The compiler partition and dependency choices are witnesses. The node's
original build graph remains unknown.

## Reproduction

Run from the repository root with cached dependencies and rustc 1.95.0.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-smallmap-readers
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_smallmap_readers_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) records two fresh compilations and the
corruption tests. [Records](records.json) include unplaced compiler bodies,
symbols, object FDE bounds, fields, addends and constants. Candidate selection
omits only the four bytes of each ELF operand. [Replay](replay.py) checks
all 52 direct calls, 27 GOT operands and 10 PC-relative data references.
The [placements](placements.json) use decoded node destinations. There is
no final byte mask. Swapping either or both destinations fails in both
directions. The tests also change function endpoints, an FDE bound, a
cleanup table with a refreshed digest, a source line, error data and an addend.

The [ledger](results.tsv) adds five exact six-field unwind comparisons for
already registered code. Recursive callee identity, complete data and
ownership coverage, and whole-ELF equivalence remain open. No gate change.
