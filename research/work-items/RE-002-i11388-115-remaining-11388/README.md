# RE-002 · #11388 · Row order selects the EvmKvsMsg byte-length error

Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. Serialization, MIT.

## Evidence

Change types: non-ui

Proof of change: The [caller](../RE-005-node115-serialization-evmkvs-decode-from-slice/)
used a stub row. The [pair](../RE-002-node115-dep-forks-bincode-fork-proof/)
tested a row separately and left the vector loop outside its claim. Combining
these paths yields a minimum budget that depends on **row order**, even when
the final charge and wire length agree. This changes whether the private
InvalidBytesLength guard can report a missing last byte.

Test results: Two identical offline replays on macOS arm64 with Python 3.12.14,
Capstone 5.0.7, pyelftools 0.33 and rustup with installed Rust 1.95.0 and
Linux x86-64 target. From repository root run

```sh
p=research/work-items/RE-002-i11388-115-remaining-11388
python3 -I "$p/replay.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) gives six ELF VA ranges, FDE addresses,
body digests, selected instructions, six rejected in-memory mutations and both
raw comparison tables. Each line gives limit then tag/cursor/charge for
large-first complete, large-first short, small-first complete, small-first short.
Rust const evaluation emits these triples in an object section. No executable
runs from that object or the capture. An initial no_mangle declaration failed
forbid(unsafe_code), so the probe uses a retained mangled static.

## Observations

At 0x5821961 the charge starts at zero. For limit mode 1 the tag reader
at 0x5821150 charges four. Tag zero selects the RDX callback 0x4e04cc0
at 0x5821993 and vector call 0x58219a4. Count and field lengths use
0x5821250, charging eight before reading each prefix. All reached prefixes
are below 251 with more than four or eight bytes remaining respectively.
Each consumes one byte. The vector shifts count by five, stores the charge
before the limit comparison, then subtracts 32 **per iteration** before
calling R14 at 0x58257a0.

Both fields call 0x5824b60. Its charge store and unsigned limit branch
precede subtraction from remaining length at 0x5824bd8. Tag 2 means over
budget. A short payload selects tag 1 before allocation or cursor advance.
The second error travels via 0x4e04de5 and the row discriminant at
0x4e04df0, through the vector copy at 0x5825812 and outer error store
at 0x5821a5c. Tag 18 in the table denotes inner vector success.
Cursor and charge are internal state at the decision, not returned counters.

## Inference and controls

Take two one-byte keys and values of lengths a and b. Prefixes and payloads
occupy 42 bytes for a+b=34. Remove only the last payload byte for short cases.
The three possible charge maxima are 76 after reservation, 61+a after
the first value charge, and 46+a+b after the second. For a=23 the peak is
84. For a=11 it is 80. At limits 80–83 a short large-first batch stops at
cursor 5 with tag 2 and charge 84. Reversing the rows before truncation
reaches cursor 19 with tag 1 and charge 80. At 84 both short cases reach
tag 1, at cursors 31 and 19.

The closed-form checkpoints use decoded immediates. The independent Rust
loop matches 344/344 triples. A counterfactual ordinary short read (tag 0)
instead of the fork guard misses exactly eight. This is a synthetic control,
not a compiled upstream release. Six operand mutations are checked separately
from digest validation.

## Limits

Static projection assumes successful allocations, valid slice state and the
selected short prefixes. The replay checks selected instructions and direct
FDE records, without executing or emulating the node. No new byte windows,
masks, helper identity, original source revision, production limit setting,
integration or gate credit. Next check extended prefixes and slow-path cursor
effects under the same outer reservation.
