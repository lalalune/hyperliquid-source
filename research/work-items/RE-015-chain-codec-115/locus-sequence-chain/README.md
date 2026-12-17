# RE-015 #3909 • Positional Locus chain

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 17c6d8c225173529fd31738ddc9260ec1d8ae6b8.

## Reproduce

Run at this revision from the repository root on Linux x86-64 with
rustc 1.95.0, Python 3.12, Capstone 5 and GNU binutils.

```sh
p=research/work-items/RE-015-chain-codec-115/locus-sequence-chain
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records exact versions, source, lock and optimized build
hashes, test counts, selected ELF VA instructions and full helper FDEs.
The replay decodes [0x1f7e100,0x1f82681) and [0x4112920,0x4116e5e)
and follows each of six sequence access calls to its missing branch.
The first flag starts at 1 and clears on the first element. At length 5
the calls at 0x1f806bb and 0x4114ea3 therefore require a separator.
The two helper FDEs [0x1dbe700,0x1dbe82f) and [0x3f4cb30,0x3f4cc5f)
supply the whitespace mask, cursor commits, bracket, comma and four
peek codes. A bare close leaves the bracket and selects length 5.
After a comma it selects 21. EOF changes from 2 to 5 across the comma.
Other nonseparator bytes before the comma select 7.

The short sequence calls 0x2cf1300 or 0x45a8f80 with the template
at 0x44a7ff inside the helper. Relative relocations at 0x6422008 and
0x647d2c0 resolve the 29-byte expectation to 0x5d3c13 and 0x7c377d.
The formatter adapters at 0x2d49fb0 and 0x452a050 dispatch via +24
to 0x5c4f180. Rendering uses inferred decimal formatting for 5.
The success branches call the same chain readers as the map at
0x1f8107b and 0x411587b, forwarding errors from result+8. The
successful positional stores at 0x1f81f88 and 0x4116798 independently
confirm the same result offset +0xb9a after later fields succeed.

## Implementation and comparison

Before this change the caller had to position the reader on a value.
Independent MIT Rust read_sequence_chain in src/node115-chain-name-codec
now handles the sixth access, retaining the reader state and handing
off to read_next_chain_value. Fixtures start after five synthetic elements.
They model the observed separator branches and use the prior static
visitor interpreter and depth and payload contracts. All 256 candidate
separator bytes, EOF, whitespace, four names, unknown names, object
forms and malformed payloads are represented. 1,812 records matched
including cursor, depth, outcome, position and short length text.
Six corrupted expectations rejected. Repeated optimized builds, 27
tests, fmt, Clippy, 640 map and 3,060 field cases and the two prior
558-byte compiled comparisons passed. No captured execution.

No new compiled registration or gate. The access and formatting helpers
are dependencies here. Full formatter, allocation, cleanup, malformed
UTF-8 and other element readers remain open. Next trace outer delimiter
error precedence and depth restoration after the chain read fails.
