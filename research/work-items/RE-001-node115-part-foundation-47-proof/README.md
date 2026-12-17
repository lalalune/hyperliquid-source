# RE-001 #3906 · Foundation 47 · Node #115 seven-byte pseudo-headers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial review at `919b287a3862753dd12f04ad84b687978d2d14cb`.
Tested parent 1b157f6da57ee103d6ebe0dab58b7fa07f735f00. Independent MIT Rust in `src/node115-three-digit-decimal/lib.rs`, the sole
library unit, uses only core. The lockfile has no external dependencies.
The prior [leaf proof](../RE-001-node115-three-digit-decimal/README.md)
left the caller meaning open. This change reconstructs one length arm.

## Observations

[Offline output](offline.txt) includes the FDE ranges, full body hashes,
selected caller disassembly, complete leaf and table bytes. The verifier
reads PC-relative signed starts and four-byte extents from .eh_frame using
the known encodings for these CIEs. It checks complete instruction decoding,
direct jump boundaries and all six table destinations.

* At 0x17985ce the caller saves value, name and output in R15, RBX and
  R14. Name length at +16 must be nonzero and the byte at the pointer
  from +8 must equal 0x3a. Unsigned length minus five must be at most
  five. The signed relative table at 0x486238 sends index two to 0x17987cc.
* Comparisons there split byte one into m and s. At 0x179896c the s arm
  splits byte two into c and t. The remaining compares spell exactly
  `:method`, `:scheme` and `:status`. Other names in this arm reach
  0x1798a16, writing byte 9 at +0 and byte 8 at +64.
* Only the status arm loads RDI and RSI from value +8 and +16 and calls
  0x179b360 at 0x17989a6. The length gate precedes the loads in the leaf.
  First-byte minus 58 modulo 256 must be at least 247, and both remaining
  bytes minus 48 modulo 256 must be below ten. The weighted sum fits AX.
  Zero takes 0x179869d, writing byte 7 at +0 and byte 8 at +64. Nonzero
  stores a little-endian word at +0 and byte 7 at +64. Thus 099 leaves
  byte one untouched whereas 100 overwrites it with zero.
* The error and success paths call through [rax+32] at 0x17986b8 or
  0x1798a31 before common cleanup at 0x1798a34. The projection stops before
  these calls. The 65-byte buffer covers only the observed field span.

## Interpretation and limits

The catalogue labels 0x17985c0 as h2 Header::new and 0x179b360 as http
StatusCode::from_bytes. The table and data flow independently support the
status interpretation. Both windows are already registered. No new byte
credit or gates are proposed. The independent optimized parser has 93 bytes
against 85 with no masks. Exploratory narrow integer variants also failed
to establish identity. No caller compiler match is claimed. Method and
scheme values, other lengths, ownership, indirect cleanup, unwind behavior,
original ABI and whole-node equivalence remain open. None marks paths
outside this projection. No captured code ran.

## Evidence

- Change types: non-ui
- Test results: Run the commands below on Linux AMD64 with rustc 1.95.0,
  Capstone 5.0.7 and pyelftools 0.32. Four Rust tests include all byte triples.
- Proof of change: The verifier derives names and tag constants from the
  pinned caller and builds a separate optimized consumer of the real crate.
  It checks every substitution of bytes 1–6 of three names and 000–999,
  including untouched sentinel bytes. The negative control replaces the
  seven-byte table slot in memory with the valid six-byte destination.
- Runtime logs: [Static comparison](offline.txt) and [Rust tests](tests.txt).
  The consumer runs reconstructed Rust only. The comparison uses a static
  interpretation of the instructions, with no target execution.

```sh
d=research/work-items/RE-001-node115-part-foundation-47-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-three-digit-decimal/Cargo.toml -- --test-threads=1
python3 "$d/verify.py" >work/47-replay.txt
cmp "$d/offline.txt" work/47-replay.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
