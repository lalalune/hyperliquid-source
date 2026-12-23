# RE-001 #3906 — What passes from the bridge into a ranked batch?

Foundation utilities, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference 1865f1649bc4afd12d6897ab8ddace11da2d5633.
Only this packet changes. The bridge established a serial consumer call
but left the folder body and its growth and cleanup paths unmeasured.

## Evidence

All addresses are ELF VAs. The bridge call at 0x3ebd879 reaches
[0x3913ec0,0x391403f). records.json preserves the FDE, complete bodies,
instruction traces relative to each entry, relocations and exception data.
The loop copies all 20 key bytes before loading the first capture.
0x3913f48 calls the registered IndexMap get at 0x4716be0. Null skips
the second call. On a hit, two captures are dereferenced as a word
and a byte, two more passed through, the original key goes in R9,
and the lookup result goes on the stack. The call at 0x3913f74 goes
to the RE-007-node115-position-rank function at 0x446b840. Only tag
one appends the 32 bytes starting at result offset eight.

When length equals capacity, 0x3913fa2 calls through 0x64e8ca0.
The dynamic RELATIVE addend resolves to 0x43bbe20. Its full 100 bytes
agree with the existing wave20 clone-growth linked helper. It selects
at least four entries, with alignment eight and stride 32. The body
at 0x3914009 recovers the vector from stack on growth failure. The
pad at 0x391401d instead uses saved capacity and allocation registers
for lookup or rank failure. Both skip zero capacity and otherwise
release capacity times 32 through the sized deallocator before resume.

## Reproduce

From the root with work/ present, Python 3.12.3, Capstone 5.0.7,
readelf 2.42, Cargo and rustc 1.95.0 run

    p=research/work-items/RE-001-i3906-btree-key-collector/ranked-consume
    python3 "$p/replay.py" | diff -u "$p/offline.log" -
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Use --emit to regenerate records.json and consumer.hex. The MIT replay
builds the sibling ranked-bridge model with its pinned offline manifest,
lock and vendored licenses. It makes the key copy explicit before the
lookup and models the side byte as bool. This is an inferred representation.
The separate two-stage fixture and ordering test run locally. Neither
the stub functions nor the test inputs establish scoring behavior.

## Implementation and comparison

The prior model loads the context before the copy and delays the byte
load until after the remaining pointers. The revised model reproduces
both load orders. Two independent release builds agree. Both revised
and target bodies decode to 101 instructions. The diagnostic checks
every non-control encoding, each branch mnemonic and destination by
instruction ordinal, and the five call sites separately. It rejects
the prior body and eight mutations. At +226 Rust emits a five-byte
direct grow_one call and the target a six-byte indirect call. Four
internal branches span this difference. The first two source calls
are stand-ins with the observed argument layout.

The LSDA pointer resolves to 0x2d373c. Lookup and rank are covered by
[131,185) with pad 349 in the target and 348 in Rust. Growth is covered
by [221,232) with pad 329 versus [221,231) with pad 328. The complete
54-byte cleanup suffix agrees after placing GOTPCREL and PLT32 fields
with S-4-P. No additional registration for the suffix.

## Results and limitations

One full consumer measured, zero raw or qualified matches, one unequal
extent (382 Rust, 383 target). No aligned byte count or masks. The
controller proposal records only an extent mismatch, conservatively
attributed to the Rayon dependency because the application filter
is inlined into Folder::consume_iter. No gate request. Actual linked
calls, exception metadata identity, full data and ELF remain open.
Next test the crate boundary for grow_one against the indirect call,
without changing the established lookup or position-rank ABI.
