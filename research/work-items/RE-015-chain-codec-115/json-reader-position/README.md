# RE-015 #3909 • Where JSON chain errors get their position

Global configuration, node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a4fc2b58c197af1a2fe631efd51208ba8905de8c. The sibling
json-initial-location packet stops with an unpositioned message. This
increment follows four direct reader calls through replacement of that box.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3
and Capstone 5.0.7 run

```sh
q=research/work-items/RE-015-chain-codec-115/json-reader-position
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The script specifies locked offline checks and two optimized probe builds.
offline.log preserves their results, source hashes, linked ELF VA ranges
(half-open FDE extents), raw bytes, disassembly and RELATIVE records.
Only independently built Rust executes against synthetic inputs.

## Evidence

Reader starts 0x1ded990 and 0x1e220f0 call visitor 0x2690d70.
Starts 0x3f7be60 and 0x3fbaf10 call 0x46826b0. For tag 1 all four
load the pointer eight bytes past that tag. Helpers 0x2cf8390 and
0x4671240 return the existing pointer when +24 is nonzero. Otherwise
they call 0x1d77b20 or 0x3ef3450 before releasing the old 40 bytes.
The reader fields at +24/+32/+40 supply data, length and index to
[0x5c56920,0x5c569d8). The tail through 0x64e0b08 resolves to
0x5c54800 which carries the first 24 bytes forward and stores line and
column at +24 and +32 in a new 40-byte allocation.

Two indirect calls with needle 10 resolve via initial dispatch cells.
The fallback at 0x4756370 compares backwards from end minus one.
0x47569d0 counts forward matches. Their inferred contracts agree with
the registered SliceRead position_of_index body. The first result
sets the offset after the last LF or zero. The second counts LF up
to that offset, then 0x5c56990 increments the count and 0x5c56995
subtracts the offset from the index.

## Implementation and comparison

Independent MIT JsonChain::with_reader_position in src/node115-chain-name-codec
uses one forward pass over a supplied consumed prefix. The oracle checks
linked operands and uses separate reverse search and prefix count operations.
It compares position, message allocation retention, code and outer allocation
replacement for every CR/LF sequence through length 11 and seven longer or
escaped cases, each with four initial position pairs. Some are synthetic
helper states outside valid JSON. For the raw prefix CR LF followed by two
spaces and quoted é plus a six-byte escape the previous visitor returns
(0,0) and the finished result is (2,12).

## Results and limitations

16,408/16,408 matched. Four flipped expected fields rejected. Nine tests,
formatting, Clippy and repeat build comparison passed. This is static
contract validation, with no target execution, SIMD equivalence, unwind,
OOM, full input parsing or compiled identity claim. No masks, registrations
or gate changes. Next recover key-reader delimiter and peek error behavior.
