# RE-005 #3912 · Hip3 Star clone dispatch and the shared OrderAction ABI

Which call implements a proxy order inside the unmatched 6,219-byte clone,
and how does the caller distinguish it from oracle updates and cancellations?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bf0aa906413e5f939677e90712503e713629347f plus this packet only.

[Issue 3912](https://github.com/lalalune/hyperliquid-source/issues/3912)
remains valid against this checkout. The supplied checklist and the issue
link in ../RE-001-node115-noop-preimage agree on the repository and number.
No live issue metadata was accessed. The action-wire identity gate is false.
PROGRESS already lists 0x5430950 and 0x5b5ce60 as OutcomeDeployOperation
and 0x5b6ee00 as a row iterator. It lacks a window starting at 0x5b58140.
The seed catalogue has no inferred candidates.

## Observations

The [Action clone study](../RE-005-i3912-action-clone/README.md) identified
arm 68, inlining and the optional assets hypothesis. The
[payload study](../RE-001-i3912-payload-clones/README.md) matched the
555-byte OrderAction helper. This packet connects both of its direct callers,
checks the nested table separately and follows their result stores.

* At 0x5b3ea2d the unsigned subtraction by 0x86 has a below-base fallback
  to index 20. Words 0x94 and 0xca select slots 14 and 68 of 0x93dcdc.
  Both advance the input by eight. The former calls 0x5b4aa60 at 0x5b3eeff.
  The latter calls 0x5b58140 at 0x5b3fc6f and copies 160 bytes back via memcpy.
* Hip3 byte 17 at table 0x93def8 reaches 0x5b587ed. The empty and successful
  nonempty dex paths converge at 0x5b58c6d. With H = 1 << 63, the word
  at Hip3+8 equal to H+7 bypasses the proxy table. Hip3+16 equal to H
  takes the tree clone at 0x523d570 with source Hip3+24, which can call
  0x5237560. Otherwise the queue clone at 0x5842570 receives Hip3+16
  and scales its length by 48. The common oracle path restores H+7.
* Other words use slot 5 when the sign bit is clear, otherwise word XOR H.
  The signed relative entries at 0x93df40 start exactly 18 slots after
  the Hip3 table base. Reading 25 entries as one dispatch would conflate
  two different index computations.

| Proxy slot | Entry | Observed operation |
|---|---|---|
| 0–2 | 0x5b58ccf | Shared inline copy to the order-sized scratch region |
| 3 | 0x5b59492 | RawVec allocation at 0x5963880, alignment 8 and stride 16 |
| 4 | 0x5b59480 | H at Hip3+16 skips allocation, else alignment and stride 4 |
| 5 | 0x5b5951a | Call 0x5b4aa60 at 0x5b5951f with RSI = Hip3+8 and RDI = RSP+16 |
| 6 | 0x5b59529 | GOT 0x64df710 resolves to String clone 0x141e750, plus 20 bytes |

The move analysis tracks all 88 storage bytes from each OrderAction return
slot to destination +8. In the nested path destination is the Hip3 temporary.
The next 20 bytes come from Hip3+96 and the dex triple at +120 is length,
new pointer, length. Thus the nested order begins at Action+16 versus +8
directly. The callee reads count at +16, scales by 56 and returns a vector
with capacity equal to count. The log rechecks the earlier object against
#115 with only its eight recorded four-byte relocation fields excluded.
All incoming call operands are checked without masks.

## Interpretation and limits

Names follow the Action harness. Slot 5 is the order vector capacity niche.
H+5 also indexes slot 5 mechanically. This gives no evidence of a valid
negative capacity. Slots 3 and 4 fit Cancel and CancelAll with optional
assets. Slot 6 fits SendAsset. The two oracle representations fit a tree
and a deque, whose concrete key and row types remain open. The helper
identifications use the matching FDEs in docs/PROGRESS.md, including
RE-002 sysroot and collection comparisons.

The independent MIT Rust witness uses native enum layouts with opaque order
fields, representative containers and an explicitly ordered outer Star
wrapper. Its compiled selector and field offsets are checked separately
from the target branches. Route numbers are local test labels. The witness
does not determine original field names, padding contents, valid wire tags,
unwind behavior or the rest of Hip3. No new registerable window, gate or
whole-body equivalence claim. The SetSubDeployerInput loop remains open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc +1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU binutils 2.42.
Run from repository root with work/index/node-115-fde.tsv present.

```sh
set -e
p=research/work-items/RE-005-node115-i3912-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" > work/i3912-b.log
diff -u "$p/offline.log" work/i3912-b.log
```

Replay invokes rustc +1.95.0 -O --emit=asm,link --out-dir work/i3912-b
on layout.rs and runs only that new witness. It reads ELF relocations via
readelf -rW. Initial make doctor reported rustc available and Ghidra absent.
make verify passed target signatures and imports then stopped at the
pre-existing tools/elf_index.py digest mismatch. Full checks are centralized.

Proof of change: Replay passes and rejects both an in-memory rel32 redirect
to the registered 519-byte sibling and substitution of the CancelAll slot
for Order. Restoring both passes again.

Runtime logs: [RE-005 #3912 static comparison and controls](offline.log).
No captured execution.

UI video: N/A

Benchmarks: N/A

On-device testing: N/A
