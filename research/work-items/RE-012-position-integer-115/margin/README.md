# RE-012 #3921 | Position margin selection and output +0x68

Info API, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working reference 7b1575460db65981f2b7b7b0c2d31c869e8ca31c.
Independent MIT Rust in src/node115-position-integer/margin.rs, compiled
directly as a no_std rlib. No Cargo graph or lockfile. The existing project()
stops at entry division. This separate point API takes its successful product
word interpreted as i64, after any intervening price checks succeed.

## Reproduce

From repository root on Linux x86-64 run
`python3 research/work-items/RE-012-position-integer-115/margin/check.py`.
Compare stdout with offline.log. The script pins the whole ELF, prints tools,
GNU readelf frames and RELATIVE records, and objdump -dw -Mintel slices
with raw bytes at linked ELF VAs. Only source-built drivers execute.
The .rodata VA equals file offset here. See also the producer attribution
and caller census in RE-001-node115-position-response-entry-quotient.

## Evidence

Calls at 0x2371089 and 0x23712df reach FDE [0x2c7fd80,0x2c80666).
Position input +0/+4/+8 supplies tag, zero-extended divisor and signed
adjustment via stack +0xc/+0x48/+0x68. At 0x2c800df NEG/CMOVS takes
the product magnitude including MIN. DIV uses 32 bits through UINT32_MAX
and 64 above. Both DIVs precede the tag comparison, so even tag 1 with
divisor zero reaches a divide exception boundary. No claim that a valid
caller supplies zero. Other tags keep the quotient. Tag 1 at 0x2c801a7
adds the adjustment to the signed product. JO to 0x2c8056a forms the
saturation endpoint from the wrapped sign and calls via 0x64e4ea8
(0x4524e40). On ordinary return CMOVG clamps the result at zero.
The diagnostic flag means that call edge, without assuming its effects.

Both stores to stack +0x30 precede optional 0x64e7f28 → 0x2f063f0.
On the normal packing path 0x2c8039e reloads this word. Unpacking with
0x451210 and subtracting 0x450170 converts its unsigned halves to doubles.
ADDPD recombines them. The low lane divided by 10^6 at 0x450e80 goes to
output +0x68 at 0x2c804a5. Margin is an inferred field name.

## Implementation and comparison

Before, neither this prefix nor the four-field display projection in
src/info-api supplied this selection. After, check.py compares magnitude,
selection, diagnostic and exact display bits to a static word/flag and SIMD
lane relation using target data. 2420/2420 match at rustc opt-level 0 and 3.
Five compiled corruption controls produce 844, 380, 252, 1326 and 484
mismatches. Input and stdout hashes and sample rows are in offline.log.
Default round-to-nearest assumed. This is static arithmetic validation,
not native differential execution. No instruction matching, masks, registration
or gate requested. Caller invariants, helper effects, unwind, final formatting
and integrated ABI remain open. Next examine the adjoining +0x60 ratio.
