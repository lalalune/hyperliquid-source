# RE-008 #3926 · Two consensus address predictions

Linux x86-64 node #115, ELF virtual addresses, exclusive ends.
Reference checkout `3a2ab957b183a2955a8848616ff36a956d078d9c`.
`provenance/artifacts.json` identifies `artifacts/node/115/hl-node` by SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**14/14 fields predicted, 1,301/1,301 bytes exact.** Both full FDEs already
have target-assisted entries in `research/byte-windows/seven-consensus-01-1226.json`
from [the earlier placement](../RE-008-i3926-consensus-placement/). That packet
explicitly takes the opaque callee address from the fold analysis. Here the
callee comes from three disjoint call sites. The two tree steps come from
separate cleanup paths. No additional coverage or acceptance gate is claimed.

| Original Rust object | Range | Fields | Raw equal | Placed equal | File offset |
|---|---|---:|---:|---:|---:|
| [Row fold](../RE-008-node115-jail-actions-fold/) | 0x294af20..0x294b127 | 6 | 496/519 | 519/519 | 0 |
| [Ordered timeout search](../RE-008-node115-consensus-timeout-search/) | 0x294bd80..0x294c08e | 8 | 750/782 | 782/782 | 519 |

## Offline replay

From the repository root after integration, run the following commands.

```sh
PACKET=research/work-items/RE-008-node115-consensus-timers-dec27
python3 -B "$PACKET/verify.py"
(cd "$PACKET" && shasum -a 256 -c MANIFEST.sha256)
```

For a detached packet, set `ROOT` to the reference checkout and `PACKET`
to the packet directory, both absolute. These are the generation and check
commands. Only `--write` regenerates `records.json` and `placed.bin`.

```sh
python3 -B "$PACKET/verify.py" --root "$ROOT" --write
python3 -B "$PACKET/verify.py" --root "$ROOT"
```

[Recorded replay](offline.log) used Python 3.12.14 on Darwin arm64.
The verifier uses the standard library. Static inspection also used
Capstone 5.0.7 (x86-64, Intel syntax) and pyelftools 0.33.
The original packets retain rustc 1.95.0 release builds, opt-level 3,
overflow checks, thin LTO, 16 and 5 codegen units respectively, and their
unsuccessful alternatives. This replay uses the saved compiler objects.
No rebuild, captured execution or network access.

## Evidence and separation

The verifier pins each original `bodies.bin` slice and the sequence of
(offset, ELF relocation kind, addend, symbol) from its `records.json`.
The JSON reader discards measured destinations, slots and referents.
It never uses the earlier placement's role map or linked output. The
prediction reader refuses both tested ranges. It obtains extents from
`.eh_frame_hdr` and the actual FDEs. Both generated bodies are frozen
before the whole-file digest and byte comparisons. The current registry
then confirms the target and original candidate hashes.

* **Timeout.** The [collector](../RE-008-node115-consensus-timeout-rows/)
  at 0x2351d60 has four compiler names containing `of_members0`. Only
  two are `Iterator::try_fold` calls to the search. Its typed drop
  relocations select the following disjoint routes. The iterator drop
  at 0x2480500 calls 0x244f590 at +0x19 and +0x62. The scalar and pair-slice
  drops at 0x2313be0+0x96 and 0x24acd80+0xe6 both call 0x2448aa0.
  These predict the outer and inner `dying_next` fields respectively.
  For a 20-byte key and 224/72-byte values the expected leaf size is
  align8(11 × (20 + value size) + 12). Of 209 registered steps in
  `dep-rust-alloc-02`, the checked length load and leaf/internal allocation
  constants admit one 0xa88 and **two** 0x400 candidates. The latter
  include 0x51dda90. Only the cleanup edges resolve this ambiguity.
  The scalar drop also multiplies by 96 and jumps via the registered
  `_rjem_sdallocx` slot.
* **Fold.** 0x2e098e0 calls 0x2378130, which calls the fold. Two other
  sites in 0x2e098e0 save 240 bytes and call the registered millisecond
  clock at 0x2e09bb5 and 0x2e0a03b. Both store (1, RAX), the 240-byte
  payload at block +16, a pointer at +256 and bytes at +264 and +285.
  Calls at 0x2e09c09 and 0x2e0a08f precede a 360-byte result copy.
  A third producer at 0x5a70c20 builds the same header and tail inline.
  All three second calls use slot 0x64e6c60, pointing to 0x38d9c60.
  The two clock sites' LSDA cleanup pads pass the saved RSP+0x4b0
  object to 0x38f74f0 at 0x2e10d82 and 0x2e10d6a, corroborating the
  registered Action drop. The collector confirms the cleanup panic and
  unwind calls.
* **Linkage.** Named helper rows must have the recorded FDE and body hash.
  Local indirect calls use unique GOT `R_X86_64_RELATIVE` entries.
  `memcpy` and `memcmp` use unique GLOB_DAT imports. The unwind PLT
  entry must jump to the named JUMP_SLOT. [Field records](records.json)
  give every source symbol, opcode, original and assigned little-endian
  word, destination S, referent and control. Each word is signed
  S + A − P, A = −4, P = field VA. Kind 4 uses a direct call and kind 9
  a RIP-relative GOT operand. Every other byte comes from the original object.

## Controls and limits

Changing one inner-tree witness to 0x51dda90 or one second call to the clock
slot causes disagreement before comparison. Each of 14 single-field wrong
destinations also fails the complete unmasked comparison. The records retain
all 55 initial differing byte offsets and each control's differences.

This establishes build-specific address relationships. The 636-byte callee
remains opaque. Helper behavior, the original linker inputs and whole-program
identity remain open. The next independent check would be a source symbol
for that opaque call. No registry, source or progress changes are needed
for this replay.
