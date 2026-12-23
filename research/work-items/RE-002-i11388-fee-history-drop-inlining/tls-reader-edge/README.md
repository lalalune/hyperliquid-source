# RE-002 #11388 · Fee-history reader and thread-local failure

EVM RPC, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 14611e8c85751d785c80b2501c76a8d3d6e8bf8a. MIT static replay.

## Reproduce

From repository root with work/ present, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, GNU ar 2.42 and rustc 1.95.0 x86_64-unknown-linux-gnu.

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/tls-reader-edge
python3 "$d/replay.py" >work/tls11388
cmp work/tls11388 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

[Offline comparison](offline.log) replays stored-tip-return, including its
independent range probe. Previously 0x2a21d2d had two possible RDI definitions.
At wrapper TLS state 2 the call at ELF VA 0x2a21d1f uses slot 0x64e09a8.
Its relative relocation reaches 0x5c9d1c0. The location record at 0x6443cf0
identifies std/src/thread/local.rs line 479 column 25. The 75-byte formatted
message agrees with the object. The chain continues through panic_fmt
0x1680e80 and rust_begin_unwind 0x5c826c0 to 0x5c78380. Each of the first
three complete FDEs has straight-line code ending in a call followed by
INT3 immediately outside the frame. None has a normal return path.

## Implementation and comparison

Compare the installed Rust std/core objects directly. Of three equal-extent
pairs, zero raw matches and three exact after placement (47 + 44 + 29 bytes).
Every displacement is calculated from an actual object relocation with
addend -4 and target slot or string VA. No masked bytes. The fourth pair,
AccessError Debug, differs at 50 object versus 25 target bytes. The target
tail dispatches through a formatter method with AccessError text. Keep the
mismatch separate. Three changed displacements, a substituted callee and
the prior unpruned predecessor set fail the checks.

## Results and limitations

Removing that single fallthrough leaves RDI from 0x2a21c8b. Both reader
calls now use [wrapper entry RSI + 0x3d8] + 16 under the sibling packet's
SysV and spill assumptions. This inference excludes unwind, trap resumption
and nonlocal transfers. No claim about formatter identity, downstream
panic handling, whole fork identity or a new registry window. Next follow
the poll's increment overflow to the error converter.
