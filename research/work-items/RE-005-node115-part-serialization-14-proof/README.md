# RE-005 #3907 replay forward frame on #115

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base 28fec5fc4fa3db95c0c5cdac9c0c523482d140f4. Worker part-serialization-14.

## Evidence

The RE-017 replay-forward-extraction adapter in src/node115-replay-forward-frame
could only borrow a decoded prefix. This change adds append_opaque in lib.rs
using the existing local node115-varint-buffer-writer for canonical lengths.
The reader still uses node115-u64-reader-state. The client-block-success
dependency is test-only for framing.rs. adversarial_115.rs covers input errors.
opaque_writer.rs exercises the new output direction and concatenation.

### Observed in the ELF

The verifier reads the three indexed FDEs directly from .eh_frame, resolves
their CIE and PC-relative ranges, and disassembles each complete range with
Capstone x86-64 Intel syntax. Addresses below are ELF VAs. See offline.txt
for selected instructions, raw range hashes and comparison results.

* At 0x581f160 the source at +0x178 supplies 16+4 bytes. The cursor
  advances by 20. A leading word of 0x8000000000000000 selects entry zero
  in the signed relative table at 0x935b40. Its destination 0x581f1e4
  appends zero and advances the cursor by one.
* Through the pointer at +8, the word at +0x20 goes into R15 and RDX
  for the call at 0x581f210 to 0x5822910. The latter stores a single
  byte below 251, otherwise fb/fc/fd plus 2/4/8 little-endian bytes.
  Result word 8 continues to the span at +0x18. R15 is also the copy
  count. Zero jumps directly to cursor addition. The other path calls
  through 0x64df508, resolved by GLOB_DAT to memcpy.
* The three outer capacity branches request 20, 1 and R15 bytes from
  0x5963a10 and resume at 0x581f19a, 0x581f1ee and 0x581f241.
  The helper adds the request to the cursor and updates capacity on success.

### Interpretation and limits

Origin and opaque payload follow the RE-017 interpretation. The output
model preserves prior bytes and emits no suffix. EncodeError and try_reserve
are adapter choices. Native allocation failure, exact capacities, typed
variants and transport remain outside this proof. No captured execution,
compiler identity, coverage registration or gate change. The fd branch is
checked statically only. No multi-GiB allocation was attempted.

### Reproduce from repository root

```sh
p=research/work-items/RE-005-node115-part-serialization-14-proof
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier builds the real crate and probe with Rust 1.95.0 and runs
cargo test offline, locked, with two jobs. Seven entire append buffers are
compared byte for byte to a static model using decoded thresholds, markers
and store widths. No masks. Each match line gives payload length, encoded
length, total bytes including the existing ee byte and SHA-256. Six tests
include 42 length/capacity combinations and a mutation from 251 to 507
declared bytes that must yield IncompletePayload. This tests the adapter's
rejection behavior only. Raw stdout is in offline.txt.
