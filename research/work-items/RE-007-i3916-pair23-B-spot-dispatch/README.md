# RE-007 #3916 · Which lookup bodies does the spot price selector actually use?

Component `risk`, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `979e2fa219541d989738686f494d3d5c00d0d557`. Static comparison
of the [existing selector](../../../src/node115-risk-spot-price-route/main.rs)
and its concrete map helpers in one compiler object. No captured code ran.

## Evidence

The [earlier selector packet](../RE-007-risk-spot-price-route/) compared the
caller, then fingerprinted rebuilt helpers across two checkout roots.
The 355-byte hash in that object is shorter than the 371-byte target. Here
the fixed-width build recovers the four complete helper FDEs from that caller's
own relocations. This checks one joint compilation. All four helper addresses
have existing dependency comparisons. No new registrations or gate changes.

| ELF VA, exclusive end | Inferred role | Bytes | Raw equal | Equal outside RELA |
|---|---|---:|---:|---:|
| 0x3bf61d0..0x3bf6514 | spot price selector | 836 | 754 | 747 / 760 |
| 0x47172c0..0x4717433 | IndexMap hash | 371 | 367 | 367 / 367 |
| 0x3ed2180..0x3ed2274 | 24-byte bucket lookup | 244 | 212 | 212 / 212 |
| 0x3ed2b10..0x3ed2c04 | 120-byte bucket lookup | 244 | 212 | 212 / 212 |
| 0x45927a0..0x4592977 | shared hasher write | 471 | 471 | 471 / 471 |

Of these five selected windows, one is raw equal, three are equal only
outside relocation fields and one remains unmatched. The four helpers
have 1,262 raw-equal bytes out of 1,330. Each of the other 68 bytes is
in a verified four-byte RELA field. The [records](records.json) preserve
the object bytes, target hashes, each field as decimal offset, relocation
kind, addend and destination, plus both frame records. Kinds 2, 4 and 9
mean PC32, PLT32 and GOTPCREL. No instruction, branch or register
difference is masked. The caller's 13 unequal fixed bytes still encode
opposite R8/R9 choices in 11 instructions. They remain in the comparison.

The 751-byte spot value fold loads R13 from slot 0x64e78d0 at 0x3bf4db2
and calls R13 at 0x3bf4e3b. The ELF RELATIVE addend selects 0x3bf61d0.
The first six calls within the selector have PLT32 displacement offsets
99, 115, 240, 256, 376 and 392. The three odd-numbered calls share
0x47172c0. The next three lookups in call-pair order use 0x3ed2180,
0x3ed2180 and 0x3ed2b10. At hash offset 124 the sole PLT32 field selects
0x45927a0. The verifier walks from the actual section symbols to exact
STT_FUNC extents. Every comparison reads the FDE range from .eh_frame
and decodes all instructions. Code VAs here map to file offset VA minus
0x1000. The verifier uses the ELF load mapping, including for data.

Each lookup has the same eight RELA offsets and destinations, even the
same four panic Locations. Swapping the helpers leaves five fixed
differences at offsets 122, 123, 124, 130 and 131 in each direction.
The shorter bucket uses a factor of three followed by scale eight and
key offset 8. The longer bucket uses stride 120 and key offset 112.
One edit at every helper byte in turn fails either the fixed-byte check
or the required displacement destination. The 24-byte CIE and FDE bytes
after initial_location agree for each of the five functions. CIE back
pointers and initial locations are resolved separately. The CIE has zR
augmentation without personality or LSDA.

## Implementation and comparison

[build.sh](build.sh) cross-compiles the existing MIT source with its
book-chain lockfile, IndexMap 2.10.0, hashbrown 0.15.4 and equivalent
1.0.2. A build-only reference to a standard library write function in
main makes the common write operation available out of line. No selector
logic changes. The control with an unconstrained slice gives the 371-byte
hash but leaves a one-byte difference at write offset 35. Its compare
uses R11 instead of R8. The control with a 20-byte input gives the exact
471-byte write. This width is motivated by the
[outer address use](../RE-007-risk-netting-update/outer.rs).
It is a sufficient code generation condition. The original compilation
unit and full set of use sites remain unknown.

[vendor.sh](vendor.sh) uses the target filename as a hypothesis and
changes only the temporary build's hashbrown pin to the locally
vendored 0.15.2. The lockfile comparison enforces this single version
change. The five unplaced functions and their relocation destinations
are unchanged. Following both the object filename relocation and ELF
RELATIVE slot distinguishes the versions.

| Location VA | Object with 0.15.4 | Object with 0.15.2 | #115 line and column |
|---|---|---|---|
| 0x647a958 | 91, 9 | 89, 9 | 89, 9 |
| 0x647a970 | 1919, 29 | 1886, 29 | 1886, 29 |
| 0x647a850 | 59, 35 | 59, 35 | 59, 35 |
| 0x647a940 | 90, 9 | 88, 9 | 88, 9 |

The third row is IndexMap. All four full path byte strings still differ.
The records preserve suffix, length, line, column and whole-path digest.
No path normalization contributes code or data credit. Earlier dependency
work independently reports [IndexMap line evidence](../RE-002-node115-indexmap-version-link/).

## Recheck of the issue's original six candidates

The replay separately compares the archived independent Rust bytes to
the authenticated ELF using only each packet's registered offsets. It
also includes 0x4487fa0, the other same-size residual in this checkout.
The counts describe the seven selected candidates. This step does not
recompile the six other functions or validate their complete referents.

| Start | Raw equal / size | Equal outside recorded fields | Residual bytes |
|---|---:|---:|---:|
| 0x38dfb50 | 1379 / 1450 | 1375 / 1394 | 19 |
| 0x38b60e0 | 1089 / 1263 | 1074 / 1167 | 93 |
| 0x483cdf0 | 376 / 1064 | 376 / 1064 | 688 |
| 0x3bf61d0 | 754 / 836 | 747 / 760 | 13 |
| 0x366f900 | 464 / 740 | 464 / 740 | 276 |
| 0x366cc80 | 372 / 412 | 372 / 372 | 0 |
| 0x4487fa0 | 468 / 525 | 466 / 473 | 7 |

The [range build](../RE-007-node115-mark-price-ranges/) already resolved
0x366cc80. The two oracle rows with no shared fields receive no masks.
The [resting fee candidate](../RE-007-i3916-resting-fee-rate/) places a
constant load at a different instruction offset. Its ledger count above
repeats the recorded object mask and does not prove a corresponding
aligned target operand.

## Reproduce

From the repository root, install Rust 1.95.0 with the x86_64-unknown-linux-gnu
standard library. The recorded host is Darwin arm64, LLVM 22.1.2,
Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7. Use a fresh ignored
directory. No network, node runtime, external linker or target execution
is needed. The book-chain binary link uses /usr/bin/true. Only compiler
objects and dependency rlibs enter the comparison.

```sh
p=research/work-items/RE-007-i3916-pair23-B-spot-dispatch
out=work/i3916-spot-replay
bash "$p/build.sh" "$out" &&
bash "$p/vendor.sh" "$out" &&
python3 -B "$p/verify.py" "$out"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The initial export used --write. [offline.log](offline.log) retains
the two builds per configuration and the [verification](verify.py).
External panic implementations, linked addresses, route price and
product helpers, diagnostic file bytes and full risk identity remain
open. The route probe's financial callbacks are opaque. Next compare
the selector and actual pricing helpers in one compilation while
retaining the matching lookup and frame records.
