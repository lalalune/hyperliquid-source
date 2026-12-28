# RE-006 #3915 · Which side reaches perpetual release?

Orderbook, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static result for the
resting branch only. The [live shard](../../byte-windows/ob-unlinks.json)
registers an extent mismatch of 8,485 Rust bytes against 8,730 native.
The [alternate build](../RE-006-i3915-unlinks/BINDINGS.md) remains
8,495. No replacement, aligned comparison, normalization or gate requested.

## Observation

[Replay log](comparison.log) includes the original and revised comparisons.
ELF VAs use .text file offset VA − 0x1000. The E8 at 0x23cdf16 reaches
0x23ce3e0. The PC-relative FDE at file offset 0x11076c4 ends at 0x23d05fa.
The replay decodes all 1,730 instructions. Call names and GOT destinations
follow [unlinks](../RE-006-i3915-unlinks/comparison.json).

* Slot stride is 0x110. After the first tag check, 0x23cf564 reads
  slot+0xd2 into EDI. DIL selects the signed price and is zero extended
  into ECX. The spill at 0x23cf58d precedes the shift for half selection.
  Level maintenance at 0x23cf954 can be skipped. The release call at
  0x23d029c (slot 0x64e5a48 → 0x4487db0) receives ECX from this same
  rsp+0x40 via 0x23d0295, after the mutable group lookup.
* The second tag check precedes memcpy at 0x23cf9e7 from slot+8 into
  rsp+0x98 for 0x108 bytes. The free tag follows. The byte at
  rsp+0x162 is thus slot+0xd2 in this later copy. It goes to
  rsp+0x26c, offset 0x4c of the tag-2 event at rsp+0x220.
* In the archived [Rust symbol](../RE-006-i3915-unlinks/bodies.bin)
  offsets 0x160e and 0x1641 copy through rsp+0x210 to rsp+0xa8.
  Event offset 0x4c receives rsp+0x172 via rsp+0x78. The Rust release
  wrapper gets R8D from the word at rsp+0x170 shifted by 16 and masked
  to one bit. Both therefore use the later side, consistent with
  [finish](../RE-006-i3915-unlinks/lib.rs) passing core.side.

## Inference and controls

Carry the side used for half selection through to perpetual release.
Keep the removed side for the level event. [side.rs](side.rs) projects
these two inputs and outputs independently. The x86-64 Rust tuple uses
AL and DL. Both objects were built twice and their complete .text.sides
sections compared within each mode. The original fails two of four
symbolic input pairs and the revision passes four. Flipping the release
load displacement to 0xd3 is rejected. Unequal sides are provenance
controls only. No evidence here shows that maintenance changes a side
or that valid orders behave differently.

Reachability removes each listed mandatory site in turn and tests for
a bypass. Calls fall through, branches include both edges, and traversal
stops at returns, UD2 or the FDE boundary. This overapproximates ordinary
flow and excludes exception edges. Stack checks cover explicit RSP
operands and assume normal ABI preservation and no hidden alias writes.
The logged instruction chains were reviewed manually. No helper, relocation,
vtable, unwind or whole-ELF identity claim. Next test the saved side in
the full finalizer with the existing locked dependency build.

## Offline replay

From repository root with Python 3.12.14, Capstone 5.0.7, rustup rustc
1.95.0 (59807616e, LLVM 22.1.2), Linux x86-64 target and GNU objcopy
2.47.20260726 on PATH. Tested on macOS arm64. Only temporary objects
are built. No target or probe execution.

```sh
p=research/work-items/RE-006-i3915-115-23ce3e0
python3 -B "$p/replay.py" | diff -u "$p/comparison.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Compiler invocation for each of original and revised, with temporary output names

```sh
rustc +1.95.0 --target x86_64-unknown-linux-gnu --crate-type lib -O --emit=obj --cfg "$mode" "$p/side.rs" -o "$tmp/side.o"
objcopy -O binary -j .text.sides "$tmp/side.o" "$tmp/side.bin"
```
