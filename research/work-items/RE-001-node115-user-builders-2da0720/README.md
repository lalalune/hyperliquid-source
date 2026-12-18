# RE-001 #3906 · User map constructors at 0x2da0720 and 0x2dae7c0

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Baseline 90570199e7. Do the duplicate-looking
visitors in RE-008-alt-top-state-trackers call one builder or two?

## Target observations

The following are full .eh_frame FDE extents in ELF virtual addresses.
Each column lists five caller starts and the call sites inside them.

| [0x2da0720, 0x2da08cd) | [0x2dae7c0, 0x2dae96d) |
|---|---|
| 0x27ada20 / 0x27adc27 | 0x27c4860 / 0x27c4a6e |
| 0x27ab5a0 / 0x27ab6bc | 0x27c5aa0 / 0x27c5bbc |
| 0x27d5000 / 0x27d51a6 | 0x280f410 / 0x280f5b6 |
| 0x27dcc10 / 0x27dcda5 | 0x2817820 / 0x28179b5 |
| 0x27f3990 / 0x27f3b14 | 0x2810c70 / 0x2810df4 |

At 0x27adb29 the left map calls 0x1b8ddb0 directly. At 0x27c4972
the right map calls 0x17ca1c0, which calls 0x1b8ddb0 at 0x17ca1f5.
Both maps call 0x17bf4a0 for the value. It passes length 20 on both
branches and reaches a hex string or byte formatter via 0x17f9100
and slot 0x6436708. The sequence visitors call 0x1a29280 and 0x1a4b780,
which both call 0x1b8ddb0 directly. That pair alone cannot distinguish
the extra key layer. The JSON pair calls 0x1ddcd40 and 0x1de2070.

## Inference and compiled checks

String to User and TokenName to User are row models consistent with
the two MessagePack maps in RE-008-alt-top-state-trackers and
RE-008-alt-spot-evm-outcome. The wrapper in the second model preserves
the key distinction. Its original name and validation rules remain
unknown. Each builder advances 48 bytes in the duplicate test at
+0xbe and compares the length against 64 at +0x123.

- The two typed roots alone gave 467 bytes at six units and 453 at
  four. With the seven compact-builder roots present at six units,
  Rust emits two 429-byte functions with one unlinked text hash.
  Their ordered helper symbols differ in all seven internal roles.
  Two distinct linked destination vectors and two target hashes
  justify two extents. There is only one compiler instruction shape.
- Each has 387 raw equal bytes. All 385 bytes outside 11 four-byte
  PLT32 and GOTPCREL operands with addend -4 agree. No raw-equal
  body. The checker resolves direct destinations, both driftsort
  slots and allocator and unwind references, and compares FDE, CIE,
  CFI allowing alignment NOPs and 28 LSDA bytes per builder.
- On each side, shrink, insertion and three cleanup helpers qualify
  in the six-unit build. Tree and driftsort measure 727/375 and
  283/277 compiled/target. A separate ten-unit rlib linked with
  ThinLTO recovers all 14 callee bodies by exact mangled name.
  Six shrink, tree and sort unwind tables give another 136 matching
  LSDA bytes. No helper or visitor registration. The remaining
  helper unwind records, recursive bindings, original compiler units,
  data, allocator internals and whole ELF identity are open.
- Both shifted ranges fail for each builder. A low bit change in each
  byte fails comparison or the destination check. Swapping the two
  targets passes masking and fails the ordered vector in both
  directions. No gate change.

## Replay

At repository root with Linux x86-64, rustc 1.95.0, locked dependencies
in cache, Python with assertions, pyelftools, Capstone and GNU c++filt.
Uses the MIT SmallMap source and allocator build from text-builders-2dacee0,
the roots and link reader in compact-builders-2da4e70, and two fresh output
trees. No built program or captured code runs.

```sh
p=research/work-items/RE-001-node115-user-builders-2da0720
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/user-builders.log
cmp "$p/offline.log" work/user-builders.log
python3 tools/byte_window_overlaps.py
```

Initial capture used users.py with the first build directory and
`--write`. Register with RE-008-alt-state-decoders/census.py using
`--packet "$p" --register`, followed by make catalogue.
