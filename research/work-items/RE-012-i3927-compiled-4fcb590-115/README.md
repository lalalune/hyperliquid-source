# RE-012 #3927 | Typed cleanup from the freeze writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `3a2ab957b183a2955a8848616ff36a956d078d9c`. MIT experiment.

[writer.patch](writer.patch) applies only in scratch to
[wave34](../RE-012-node115-node-runtime-profiled-locks-wave34/harness/src/freezes.rs).
It uses the [existing ABCI declarations](../RE-012-i3927-freeze-return-115/verify.py)
for Bundle and Saved. The first vector and history retain wave34's opaque
drops. The 18 engine stores cover 249 bytes. Adding Saved and the trailing
flag gives an aligned 256-byte Applied. Its +24 vector survives in the
80-byte return. Status starts at +40 with hardfork version, height and EVM
block number followed by time and the second flag. These names are inferred
from the +0x18/+0x28/+0x39d8 loads at 0x4fcb89c onward and the latency path
through 0x51c9a70 to 0x51c9fd0. The patch makes their placement explicit.
The previous compiler layout already ordered the words this way.

## Observed result

The baseline reproduces every byte of wave34's 2261-byte writer.
Both objects still exceed the 2248-byte FDE by 13 bytes. The stack reservation
moves from 0x158 to 0x1b8 against 0x1c8. Raw equal bytes rise from 497 to 499.
Excluding the union of both sides' four-byte reference fields leaves 1777
common offsets, with 457 then 459 equal. Only displacement bytes +25 and
+530 gain equality. These are positional diagnostics. CFI differs in both
builds and 76 of 152 LSDA bytes still differ. Augmentation agrees.

The stronger result is which drops this writer actually instantiates.
Pairing all 70 direct calls and RIP references in instruction order, the
following zero-based ordinals connect model relocations to node calls.

| Ordinal | Node destination | Model drop | Old size | Typed / target | Equal outside fields |
|---|---|---|---:|---:|---:|
| 49 | 0x4f31f60 | (Outcome, f64, f64) | 192 | 86 / 86 | 70/70 |
| 51, 54 | 0x4f30fd0 | Outcome | 192 | 86 / 86 | 70/70 |
| 65 | 0x4f2fd70 | Vec of Bundle | 192 | 86 / 86 | 70/70 |

All three call the same instantiated Vec drop at 0x5b4dae0 (118/118),
which calls the ABCI reply Outcome drop at 0x5b232a0 (390/390).
All five have equal raw CFI programs, augmentation and LSDA bytes over
the model table lengths. The checker follows actual object symbols,
checks all 19 helper fields including the shared sdallocx slot and unwind
PLT, and compares the 13 PC32 table entries against 0x93dc60 by relative
destination. Wave34 supplies the external bindings. The model table uses
symbol offset + addend minus field offset. No instruction rewrites.

Foundation records already cover individual helpers. This connects them
in one writer build. Identical outer bodies cannot distinguish source types
by themselves. Call pairing relies on order. Other writer references,
helper implementations beyond this chain, runtime behavior, full unwind
semantics and whole-ELF identity remain open. No new window credit or gate
change. An exploratory substitution of the entire ABCI result including
its different receipt drops produced 2188 bytes and 175 raw equal, so the
patch keeps the established +0xf0 and 0x168 receipt boundaries.

## Evidence and replay

Change types: non-ui. Test results: Darwin arm64, Python 3.12.14,
Capstone 5.0.7, rustc 1.95.0 (59807616e), GNU nm. Two builds reproduced
[baseline.log](baseline.log) and [typed.log](typed.log). The logs include
raw bodies, field offsets, CFI and LSDA. The per-body outside count
excludes model fields only. Wrong symbol, changed call displacement and
changed jump table were rejected.

Run from repository root with the pinned artifact and Linux target installed.
The focused build compiles the wave34 dependency sources directly, omitting
unrelated writers and native allocator linking. Plain library emission
lost the timing inlining. The ThinLTO linker argument invokes only
collect.sh to retain relocatable objects. No linker or node runs.

```sh
set -eu
export PATH=/opt/homebrew/opt/binutils/bin:$PATH
root=$PWD
p=$root/research/work-items/RE-012-i3927-compiled-4fcb590-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
t=$(mktemp -d)
cd "$t"
export TMPDIR=$t
bash "$p/build.sh" "$root" "$p"
for model in baseline typed; do
    python3 -I -B "$p/check.py" "$root" "$model" > "$model.log"
    cmp "$model.log" "$p/$model.log"
done
```
