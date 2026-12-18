# RE-004 #3913 · How does FeeTracker write total_fees_collected?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree bdff2bb196. Static analysis. One serde_json field
specialization qualifies after relocation. Dependency only, no gate change.

## Evidence

ELF VAs, exclusive ends. The .text E8 scan with decoded callers finds
0x3c1cf50 (FeeTracker compact, RE-001-node115-first-party-serialize-wave5-census).
At 0x3c1d107 the bytes 48 8d b3 78 01 00 00 48 89 e7 put RBX+0x178
in RSI and RSP in RDI. The call at 0x3c1d111 reaches 0x3d2c1d0.
FDE 0xe59c88 covers [0x3d2c1d0,0x3d2c291). No claim about indirect
or tail callers.

The key reference at 0x3d2c1e4 selects 20 bytes at 0x7b9cdf. The
writer calls 0x4713ba0 and checks the tag. With at most one free byte
it calls 0x43bd910 to reserve two. At 0x3d2c216 the little-endian
store writes 3a 20. At 0x3d2c224 the writer loads a qword from the
saved value pointer into RSI, loads the output vector into RDI and
calls 0x41d5380. Success sets the byte at serializer +32.

The destination negates RCX and conditionally restores RSI on a
negative result at 0x41d5391. census.py authenticates all 474 bytes
against the [signed integer probe](../RE-002-node115-json-vec-integers-link/).
This supports signed i64 JSON output. The original newtype, accounting
units, and sign constraints on stored values are unknown.

## Reproduce

From the repository root, Linux x86-64, Python 3.12, Capstone 5,
GNU nm, rustc 1.95.0 and cached locked dependencies. Only Rust model tests run.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-total-field
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The MIT probe reuses the locked TokenInfo harness for serde and
serde_json and adapts the RE-004-fees-destination verifier. ThinLTO,
one CGU, overflow checks, -O, inline threshold 100, inline hint and
cold callsite thresholds 80, cold import multiplier zero. Two target
directories. Regenerate with `python3 "$p/census.py" --write`.

## Implementation and comparison

The test container and second signed field expose a shared serialize_i64.
Taking function pointers preserves the adapter and reserve ABIs.
A plain i64 probe at the same length passed the integer by value
or loaded it before the key call. Cell delays the load until after
the separator. It models load timing only. The second field is a
probe input, with no attribution to the next FeeTracker field.

Two full post-LTO STT_FUNC builds agree. 164 of 193 bytes agree raw,
zero raw-equal bodies. All 193 agree with exactly three PLT32, three
PC32 and two GOTPCREL fields of width four and addend -4 placed.
census.json preserves both hashes, target bytes, bindings and unwind.
bodies.bin holds the unlinked code. The verifier checks both GOT
RELATIVE targets, the panic message and Location line, column and
path suffix, and all direct calls. The CIE matches and the FDE matches
outside CIE pointer and initial PC. Each low-bit change at the 193
positions fails. Capitalizing the key leaves code identical but
fails the data check. Eight independent Rust boundary cases include
both i64 extrema, -1, 0, 1 and the 9999/10000 transition.

## Remaining gaps

Key, signed integer and reserve bodies in this build measure 1030,
175 and 127 bytes versus 520, 474 and 142. No helper or copy credit.
No vtable operand observed. Full data placement, source paths,
exception/runtime closure and component identity remain open.
Next compare the adjacent totals with their own numeric destinations.
