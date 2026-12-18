# RE-011 #3918 · Sealed header and signed wire byte sequences

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline df6e015a40. Static ELF comparison with independently
compiled Rust. No gate changes.

## Observations

| Record | Full FDE | E8 caller in FDE | Raw | Outside relocations |
|---|---|---|---:|---:|
| SealedHeaderWire | 0x18027b0..0x18028f1 | 0x1bf3807 in 0x1bf2a40 | 271/321 | 269/269 |
| TransactionSignedWire | 0x47df990..0x47dfbd9 | 0x49f90ec in 0x49f8310 | 543/585 | 541/541 |

At 0x1802804 the first reader calls 0x264e150. All 121 bytes match
outside relocations for a FixedBytes decoder. On the second field the
reader instead constructs an unexpected unsigned value. The expected
type vtable at 0x642c498 points to 0x22f5b40, which references
`struct Header` at 0x458b5c. The reader calls 0x18be120 at 0x18028cd.
The two-element record description at 0x641d040 and the caller bind
this to the open reader in RE-011-node115-evm-sealedblock-seq-1802490.

The second function is a separate ELF copy of the 585-byte visitor at
0x2f8cc50 in RE-011-evm-system-seq-183ae60. Both produce compiler body
SHA-256 `77748fdc139b9b6c9121030837b4bc4975f8e55d96f6a7c0be6771860cd467d5`.
Only the disjoint target extent is new. Count the source implementation
once. Here the calls at 0x47df9cd and 0x47dfaca go to 0x4f01960 and
0x5b63ba0. The transaction decoder matches outside relocations at 133
bytes. The signature helper remains 403 bytes against 388. Its candidate
is retained as a negative result. The expected-type descriptor, formatting
vtable and location are at 0x6497ba8, 0x64978f8 and 0x649cef8.

## Model and limits

The patch adapts the MIT RE-011-alt-evm-decoders harness. It uses the
destination and signature models from RE-011-evm-system-seq-183ae60
with the derived transaction enum. That version emitted 408 bytes for
the header reader. Explicitly exposing Header's default unsigned-byte
rejection while forwarding maps and sequences to a Serde remote derive
yields the 321-byte body. This is a code generation hypothesis for the
specialized byte path. Other field representations and successful record
decoding are outside the comparison.

The two STT_FUNC bodies are stored unmodified in bodies.bin. The census
records 814/906 raw bytes equal, 810/810 outside 24 four-byte PC32, PLT32
or GOTPCREL fields with addend -4. Both CFI streams match and neither FDE
has an LSDA. It checks the literal bytes, descriptor pointers, vtable
slots, expected-type callbacks, helper comparisons and memcpy import.
Local GOT targets must start FDEs. No helper gets new credit. Transitive
callee identity, final linking, CIE and full EVM ownership remain open.

## Replay

From the repository root on Linux x86-64 with rustc 1.95.0, patch, the
locked cached dependencies and Python 3 with pyelftools, use fresh outputs.

```sh
p=research/work-items/RE-011-evm-header-seq-18027b0
out=$(mktemp -d work/header-seq.XXXXXXXX)
for pass in a b; do
    bash "$p/build.sh" "$out/$pass"
    python3 -B "$p/census.py" "$out/$pass/target/release/deps"
    python3 -B "$p/negative.py" "$out/$pass/target/release/deps"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

First capture used `--write` with census.py. Register once via
`python3 -B "$p/register.py"` and `make catalogue` with the packet staged.
Each replay rejects shifted bounds, truncation, opcode changes, each
omitted mask and 53 in-memory target mutations including call operands,
vtable data and helper entries. See offline.log.
