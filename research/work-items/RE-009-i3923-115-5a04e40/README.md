# RE-009 · #3923 · ABCI apply_block output byte +0xf8

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`.

[Compact emulation](../RE-009-i3923-apply-block-emulation-115/README.md)
already covers five freeze transitions. The [pair comparison](../RE-009-i3923-apply-block-pair-115/README.md)
checks output store coverage. This adds value checks on the expanded return
path across both timing branches and on both archived unlinked Rust bodies.
The original extent mismatches remain 6072 vs 6470 and 6326 vs 6653 bytes.
No masks, byte credit, registration or gate change.

## Observations

GNU readelf 2.47.20260726 `-wf artifacts/node/115/hl-node` gives FDEs
0x6f9b94 and 0x6f9be8 spanning [0x5a04e40,0x5a065f8) and
[0x5a06600,0x5a07eb6). In .text file offsets equal VA minus 0x1000
(`readelf -WS`). node.log uses VAs and rust.log uses section offsets.
Both report whole body hashes, selected entry loads and spills, and the
post call through the last output store.

Both layouts reload the pointer via the saved address of engine+0x450.
After post, the low 32 tag bits at +0x10e8 or +0x1c58 are tested against
the saved tag. With both set, SETNE tests inequality of the two full
64-bit payloads at the following word. Otherwise OR combines the tags.
Compact stores DL at 0x5a060d4. Expanded keeps BL through a possible
stage 4 call at 0x5a0784c and stores it at 0x5a07927. The expanded Rust
section instead loads the old tag into RBX and the new tag into EAX.
Its final BL store at +0x13ea agrees on all tested paths.

## Replay

From this directory with rustc 1.95.0 (59807616e), Linux x86-64 target
installed, Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33, run

```sh
shasum -a 256 -c MANIFEST.sha256
python3 -I replay.py | diff -u <(cat node.log rust.log) -
```

Use bash or zsh with pipefail. An optional argument supplies a separate
repository root. Only oracle.rs is compiled, as an optimized Rust 2021
Linux object. Its constant table avoids host linking and target execution.
An earlier host oracle produced the same log with SDK lookup warnings.
Const unwrap_or failed with E0658 and was replaced by match.

## Interpretation and limits

Valid Option<u64> inequality predicts 36/36 compact and 72/72 expanded
bytes in each pair. Cases include distinct inactive fillers, zero, one,
bits 32 and 63 and u64::MAX. Inverting SETNE breaks 25 and 50 cases
respectively per pair. Flipping BL across the timing call breaks 36/72
expanded cases per body. Controls perturb the interpreter only.

The replay starts at normal post return with the observed spills populated.
It assumes those slots survive, the saved address refers to the state slot,
the timing sentinel is 2^63+1, and the call respects SysV callee saves.
Other output values are opaque. It excludes invalid tags, unwinding, helper
effects, relocation resolution, data and whole-ELF equivalence. Next check
would be path-complete spill preservation from entry to post.
