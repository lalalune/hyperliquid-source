# RE-012 #3927 · outcome cache lock constructor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static object comparison for node-runtime at [0x25034f0, 0x2503a33).
The 84-byte FDE at file offset 0x111cf20 and its CIE give 1,347 bytes.
The Rust symbol covers its entire text section. **1,231/1,231 bytes
outside relocation fields agree**, including the cleanup tail. Raw equality
is 1,231/1,347. No instruction, branch or register normalization.

## Experiment

The wave 19 report records 1,380 bytes without preserving that candidate.
This fresh default build reproduces the length and spill discrepancy.
The by-value Arc uses the existing RE-007 shared layout model. The only
variable across the six builds is LLVM's memory dependency block scan
limit in the constructor crate.

| Limit | Bytes | Result |
|---|---:|---|
| default | 1380 | +33 |
| 6 | 1339 | −8 |
| 7, 8, 9 | 1347 | identical bodies and relocation rows |
| 10 | 1389 | +42 |

Default keeps the counted pointer in R14 and spills it across allocation,
with frame 0x678. At 8 the frame is 0x668. RSI goes into R13 and
[rsp+0x48]. The later cleanup reloads R13 at 0x25039e1 and tests BPL
before setting BL. The first failure skips that reload. Both arrive at
the locked decrement at 0x25039f3. Scan sensitivity establishes a
sufficient build condition. The original flags and exact payload remain
unknown. The layout, allocator, identity step and observer models retain
the assumptions of the two input packets.

Only the 29 ELF RELA operands (four bytes each, addend −4) are excluded.
Capstone checks the offsets against direct calls, RIP-relative LEAs,
loads and indirect calls. The log gives the original symbols, field offsets,
types and resolved addresses. 28 references agree in sequence with wave
19's 0x2504af0 sibling after removing symbol hash suffixes and ordinal
labels for comparison. Full names enforce one-to-one destination mapping.
The memcpy import remains a dynamic slot. Field +0x511 replaces the
sibling's value drop with Arc::drop_slow via 0x64e5f88, whose RELATIVE
addend is 0x2ee4040. Its 473-byte target hash agrees with
node115-container-drops-2ee4040. The helper is outside this match.
No linked placement, helper body equivalence, data contents, vtable,
whole ELF, behavior or identity gate claim. No registry or gate edits.

## Offline replay

Run from the repository root with this packet installed. Sources verified
unchanged from 3a2ab957b183a2955a8848616ff36a956d078d9c through
8bf9867cbffe32a5f335b85e251438a00fc1a71a. MIT input paths are explicit in
build.sh. It substitutes arc.rs for the sibling callers and includes the
shared probe definitions with edition 2024 attributes. Only the existing
foundation dependency and tiny harness are compiled. No executable runs.
Tested on arm64 macOS with rustc 1.95.0 (59807616e, LLVM 22.1.2),
Linux x86-64 target installed, Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33.

```sh
set -eu
p=research/work-items/RE-012-i3927-compiled-25034f0-115
t=$(mktemp -d)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
for i in 1 2; do
  sh "$p/build.sh" . "$t/$i"
  python3 -I "$p/compare.py" . "$t/$i" >"$t/$i.log"
  cat "$p/baseline.log" "$p/new.log" | cmp - "$t/$i.log"
done
```

Two clean builds reproduced the combined log. Each run also rejected
one low-bit flip per unmasked byte and redirection of the Arc call to
the valid observer slot. The default and adjacent failures remain in
the logs. Hex dumps are comparison output only.
