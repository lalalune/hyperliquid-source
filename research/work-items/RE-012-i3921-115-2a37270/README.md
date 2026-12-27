# RE-012 · #3921 · Interest response ownership at 0x2a37270

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 3a2ab957b183a2955a8848616ff36a956d078d9c.

## What changes on unwind

[Earlier work](../RE-015-i3921-interest-map-unwind/README.md) established the sampling call.
Decoding the reader's 16 LSDA rows and checking four cleanup pads extends this to seven
other calls. Each offset below is relative to the reader's RSP. The last column gives
the continuation after the drop returns normally.

| Protected calls (hex VA) | Pad | Helper | Argument | Reply | Continuation |
|---|---|---|---|---|---|
| 2a37553, 2a37599 | 2a37d33 | 29e5d70 | +70 | +70 | 2a37d85 |
| 2a37663, 2a376a1 | 2a37d42 | 29e8660 | +30 | +30 | 2a37da0 |
| 2a3775c | 2a37d06 | 29eb680 | +70 | +80 | 2a37da0 |
| 2a377ca, 2a37cc0, 2a37cfb | 2a37d1e | 29e5d70 | +30 | +30 | 2a37da0 |

Only the first pair continues through the atomic subtraction of 16 via the pointer
at +68, consistent with guard release. The same helper at the last three sites
operates on a different slot and skips that step. The argument +70 has two meanings.
At 2a3752b the reader saves a direct copy there while retaining the original at +8.
At 2a37700 it copies 48 bytes from +30 to +80. After sampling, 2a37762 moves just
32 bytes back to +30, which feeds the output at 2a37825.

Both direct helpers test word zero. The sampling helper tests word two.
All three send 2^63 to the tree path at 246f720 with the following field's address,
return on zero or 2^63+1, and otherwise pass the next pointer and 40 times the
word to slot 64df4a0. These are resolved instruction operands. No masks applied.

## Interpretation and limits

The Rust witness uses the [r2a layout hypothesis](../RE-015-i3921-profiled-reads-r2a-115/README.md).
The compiled constructors distinguish an absent reply from an empty tree.
The 48-byte pair starts with the reply and the 64-byte timed wrapper places
the pair at +10 hex. The cleanup paths identify which copy is treated as owned
if a call unwinds. They do not establish original key types, helper implementations,
whether a call throws, or values in unused payload bytes.

original.log retains lines 13–14 from r2a/offline.log. Its one displaced store
(15 fixed bytes) remains open, including the unsuccessful variants in
RE-015-i3921-functions-r3d-115 and RE-015-i3921-functions-r4b-115.
An isolated by-value tuple return emitted two vector stores and a standalone
native map drop inlined tree work. Neither reproduced the reader or its drops.
The earlier unwind packet's 18 differing tree bytes remain unresolved.
No full reader rebuild, new byte coverage, runtime result or gate change.

## Offline replay

From this directory with the versions in offline.log and the Linux target installed,
run `shasum -a 256 -c MANIFEST.sha256` and
`python3 -I replay.py | diff -u offline.log -`.
An optional repository root argument locates the ELF in a separate checkout.
The replay compiles only layout.rs to an object, checks FDEs and selected
instructions, and rejects three counterexamples. It executes neither artifact.
