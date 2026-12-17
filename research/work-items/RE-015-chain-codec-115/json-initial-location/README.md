# RE-015 #3909 • Initial JSON chain error location

Component constants, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base `b2315ad32163cef5f76fb4aa307c3d11595cdd23`.
The earlier visitor-error-handoff study used an opaque sentinel in the
error slot. This increment reconstructs the initial owned object and resolves
whether an embedded location changes the diagnostic.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7. From root

```sh
q=research/work-items/RE-015-chain-codec-115/json-initial-location
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

check.sh records exact commands including two optimized builds compared by
SHA-256. offline.log contains source and lock hashes, tests, raw instruction
bytes, FDE extents, data and RELATIVE slots. Only Rust built here executes.

## Evidence

Linked ELF VAs, half-open extents. Visitor 0x2690d70 calls 0x2cf1360
which calls [0x2e31fb0,0x2e32036). Visitor 0x46826b0 calls 0x45a8fe0
which calls [0x46f32c0,0x46f3346). Both nonempty paths pass aligned
rsp+24 in rsi. The low-bit test falls through to formatting via 0x64df6e8.
Both pass the resulting string by address to slot 0x64e14f0. Its RELATIVE
addend is 0x5c53f00, registered as serde_json make_error, end 0x5c54718.

The searcher at slot 0x64dfcb8 receives nine bytes at 0x945f99. After
a match, 0x5c541e0 onward scans decimal line digits, then 0x5c54248
loads the eight-byte column delimiter. At 0x5c54350 the column scan
rejects nondigits via 0x5c543a4 and branches to 0x5c5425c if bytes
remain. The quoted last name ends in 0x60 for both relocated tables.
No possible location inside the input survives this check. Both missing
and malformed suffixes zero ebp and r13d, preserving the message length.

At 0x5c542ae the stack fields are zero, data pointer, length, rbp, r13.
The request at 0x5c542cb is 40 bytes. Two 16-byte copies and a final
word transfer these fields to heap offsets 0, 8, 16, 24, 32. The
visitor stores the returned pointer at +8 and the error tag 1 at +0.

## Implementation and comparison

Independent MIT JsonChain and JsonChainError in src/node115-chain-name-codec
model the two outcomes, using a boxed string and the initial zero position.
The offline interpreter checks the visitor with a sentinel helper. Separate
static checks read the templates, table, markers, zeroing and field stores.
The suffix oracle checks decimal eligibility only. Appending a real location
after each diagnostic makes it eligible. The Rust probe checks actual
discriminants, field addresses, sizes, offsets, contents and positions.

## Results and limitations

6,734/6,734 comparisons agree. Per visitor, 4 successes and 3,363 errors
include 18 with location markers, repeated markers, embedded NUL, non-ASCII
digits, empty columns and oversized numbers. Six independent flips to tag,
payload offset, code, line, column and message failed as expected. Eight
tests, formatting, Clippy and probe reproducibility passed. No masks,
new registrations or gates. No full constructor emulation, allocator,
unwind, general suffix parsing, or downstream position correction claimed.
Next identify the actual caller that supplies decoder position on rejection.
