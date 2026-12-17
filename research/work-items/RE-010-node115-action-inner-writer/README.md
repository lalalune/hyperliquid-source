# RE-010 · Inner multisig MessagePack writer

This follows the unequal 1,197-byte candidate from the
[signer comparison](../RE-010-node115-action-signer-entry/unmatched.json).
The base is `0135e2626a7d3e125dbafcbfc8bf4ba12346f10e`. The sole target
is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the full 702-byte writer and the 1,300-byte inner signer that calls it
be recovered in the same optimized link?

## Observations

All addresses are ELF virtual addresses. The inner signer calls 0x41d4870
at 0x421bbb7. RDI points to a 24-byte result, RSI to a Vec and RDX to the
48-byte payload. The callee initializes the serializer and calls the length
writer with three. Two element writers take the original pointer and that
pointer plus 20. The final input is the child pointer at +40. With the
normal named configuration the writer calls 0x36b1600 for that child.
The other branch probes 0x36b1570 and can flush buffered bytes. Its
reachability in the named configuration remains open.

[verify_writer.py](verify_writer.py) uses the existing x86 instruction
model on a synthetic noop, two different public addresses and a guarded
256-byte buffer. It observes an array of three, two 42-character hex
strings and the map containing the noop action. The result word for
success is 0x8000000000000004. Replacing just one callee at a time with
a synthetic error tests the following order.

| Error injected at | Bytes retained | Observed result |
|---|---:|---|
| 0x3d50270 array length | 0 | Two words wrapped with 0x8000000000000000 |
| 0x41d3a50 multisig user | 1 | 24-byte error returned |
| 0x41d1a60 outer signer | 45 | 24-byte error returned |
| 0x36b1600 nested action | 89 | 24-byte error returned |
| 0x41d3f60 tuple end | 100 | 24-byte error returned |

The model checks every retained prefix, the untouched tail, output guard,
borrowed tuple and child, and that no later element runs. These are
injected failure boundaries. They do not show that a normal Vec writer
will return those synthetic errors.

## Evidence

Change types: non-ui

Test results: On Linux x86-64 both Rust links and the static probes agreed
with all 98 [signer triples](../RE-010-node115-action-signer-entry/entries.tsv).
The 294 recoveries yielded 153 addresses and 141 errors. Six writer probes
passed. Each build rejects one mutation at each of 650 non-relocation
positions and one shifted binding for each of the 13 relocation fields.

Proof of change: [build.sh](build.sh) instantiates two additional tuple
lengths with independent MessagePack assertions. This keeps tuple completion
out of the writer body. With the regular ThinLTO import settings the body
was 863 bytes and the first array marker was inlined. Limiting imports to
65 leaves both calls to the array length writer. The original 1,197-byte
body remains in the signer packet. This is a per-function experiment with
the pinned rmp-serde 1.3.0 input. It does not identify the original flags.

[records.json](records.json) retains the full target FDE from 0x41d4870
through 0x41d4b2e exclusive, the Rust STT_FUNC identity, caller and callee
fields, raw probe results and the matching 36-byte exception table.
[rebuilt.hex](rebuilt.hex) contains the unmodified object bytes. Of 702
bytes, 651 match raw and 650/650 agree outside the 13 four-byte PLT32 or
GOTPCREL fields with addend −4. Rebinding gives all 702 target bytes.
The caller is checked against the earlier complete body, relocation kinds,
offsets, callee symbols and exception table. It receives no duplicate credit.
The generated driver file has a different source location.

Runtime logs: [validation.txt](validation.txt) records the compiler, input
hashes, offline commands and outcomes. Only the independent Rust harnesses
ran. The ELF was read as data. From the repository root with the
[signer packet's locked offline cache](../RE-010-node115-action-signer-entry/README.md),
use Rust 1.95.0, edition 2021, optimization level 3, overflow checks and
ThinLTO with `-Cllvm-args=--import-instr-limit=65` on the final links.

```sh
p=research/work-items/RE-010-node115-action-signer-entry
d=research/work-items/RE-010-node115-action-inner-writer
bash "$p/build.sh"
bash "$d/build.sh"
python3 -B "$d/verify_writer.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Remaining differences

[helpers.json](helpers.json) records all seven unequal direct helper
comparisons from this build. This includes both address elements at
405 versus 357 bytes each and the three-action adapter at 785 versus
10,621 bytes. The latter exercises only noop, twapCancel and
updateIsolatedMargin. The other helper comparisons cover the byte-only
action probe, array length, unsigned integer and tuple completion. None
receives new credit. Previously registered comparisons built with other
inputs are preserved. No identity gate is requested. The next question is
why each 357-byte address element has one hex conversion at the end while
this adapter also reaches a conversion from the byte-only probe.
