# RE-005 #3929 serialization, signed header and shared vector at 0x5b56660

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c3e1374b72. One selected FDE. Does decoding a signed header before
a vector of shared buffers reproduce the row callback including cleanup?
Static evidence and unlinked Rust objects only. No gate change.

## Evidence

[records.json](records.json) contains all instructions with bytes, xrefs,
ELF VAs, hashes, RELAs, helper comparisons and unwind records. The unwind
header points to FDE 0x13be61c for [0x5b56660, 0x5b5694c). CIE 0x103d604
uses zPLR. The verifier checks the personality slot, CIE outside that
displacement and all 63 linked CFA program bytes after removing four final
object alignment zeros. The LSDA at 0x3f70c0 matches through its 36-byte
parsed table and the extra zero for the empty exception specification.
Three final object padding bytes are excluded.

* On selector 1, 0x4e05081 loads the callback in RDX for the call at
  0x4e0508d to 0x5824570. This vector reader saves RDX at rsp+40,
  uses a 400-byte stride and calls through that slot at 0x58246b4.
* 0x5b5668c calls 0x5821020. Tag 1 skips the header read. Otherwise
  0x5b566ff calls 0x59d5ea0. Its first word equal to 2^63 takes the
  error path. Both failures skip vector consumption.
* 0x5b56853 loads 0x4e05f10 before 0x5b56865 calls 0x5824c60.
  The vector reader saves RDX in R14 at 0x5824c6e and calls R14 at
  0x5824d6a. See [shared blob](../RE-005-node115-serialization-shared-blob/).
  Tag 18 selects success. Copies of 376 and 400 bytes finish the row.
  Otherwise the code tests the saved capacity at 0x5b56900. Zero skips
  deallocation. Both paths call 0x5b1fc50 for the parent. Unwind from
  the vector read drops the signed value at 0x5b10cf0 before resumption.

## Implementation and comparison

[bundle.rs](bundle.rs) adapts the MIT wave 6 header layout and Signed
reader. Bundle, Shared, field names and type boundaries are inferences.
The header implementation remains an unresolved external ABI. The vote
map value models layout only. Directly invoking Decode at the signed
field produces 718 bytes. A separate fallible signed reader propagating
the error with `?` recovers the additional stack copies.

[bodies.bin](bodies.bin) is the unmodified compiled section. 712/748 raw,
708/708 outside ten four-byte object relocations with zero operands and
addend -4. Six PLT32 references, one PC32 callback and three GOTPCREL
slots are checked individually. The helper names are inferred roles.
The node binds memcpy through GLOB_DAT, sdallocx and panic cleanup via
RELATIVE at 0x64df4a0 and 0x64df4c0 to 0x635de30 and 0x1680cab.
0x63f0a50 resolves via JUMP_SLOT to _Unwind_Resume. No other RIP-relative
data or vtable loads. The dynamic implementations and placement remain open.

The same build reproduces 0x5821020 (287/291 raw, 283/283 outside fields)
and 0x5b10cf0 (39/44 raw, 36/36 outside fields). No helper credit.
The header boundary, shared reader, vector and parent drop measure
6/1654, 196/199, 681/696 and 269/443 compiled/target bytes. Transitive
calls, layouts and unwind remain open. Next recover 0x59d5ea0 with the
address, hash vector, timestamp and parent readers.

## Reproduce

Repository root, Linux x86-64, Python 3.12, Capstone 5.0.7, rustc 1.95.0
(59807616e), LLVM 22.1.2. [Checker](rebuild.py) uses the response and
vote probes for the fork, wave 6 signed and allocator ABI models, and
the client ownership verifier for callback analysis. Direct rustc, no
Cargo dependencies. Edition 2021 except allocator model 2024, opt-level
3, v0 symbols, checked overflow, rlibs with embedded bitcode and one CGU,
16 CGUs and ThinLTO for node. No linking or execution. [Offline log](offline.log)
checks two builds, a shorter direct variant and 12 corruptions including
both ends. The final byte belongs to the panic cleanup displacement.

```sh
p=research/work-items/RE-005-node115-serialization-signed-bundle
python3 -B "$p/rebuild.py" --write --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_signed_bundle_115
```

Omit `--write` for read-only comparison. Registration uses
`python3 -B "$p/rebuild.py" --register` followed by `make catalogue`.
