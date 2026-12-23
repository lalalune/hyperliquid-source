# RE-002 #3929 · OpenSSL SSL error formatting through native-tls on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input revision `98827506961288d8db81c904c03a5038cb9adc07`. All code and table
addresses are ELF virtual addresses before ASLR. The log labels file offsets separately.

## Candidate for the coordinator

Upgrade `node115-zforks-w3-vendored-crates-475c0d0` in place. The
[linked image](linked.bin) at offset zero matches [0x475c0d0,0x475c1aa)
with 218/218 raw bytes and no masks. The [Wave 3](../RE-002-node115-zforks-wave3-byte-matches/)
compiler section matched 186 bytes. The [peer placement](../RE-002-i3929-zforks-vendor-peer-relocations/)
matched 202. Four remaining fields add 16 equal bytes, zero denominator growth.
No registration, first-party credit or gate change here.

## Caller and placement evidence

* In native_tls::Error Debug (previously linked in
  [constant references](../RE-002-node115-thinlto-constant-references/)),
  0x475bfe5 loads Ssl, 0x475bfec supplies r8 = 0x6496038 and 0x475c003
  calls through a GOT slot. The 32-byte, align-8 table's +24 relative
  relocation selects 0x475c0d0. This is a data-mediated formatting edge.
  The second table at 0x6496058 is already referenced at 0x475bfda.
* Predict the next two 32-byte tables in field order. At 0x6496078 the
  4/4 size/alignment and method at 0x475c1b0 agree with ErrorCode.
  Instruction 0x475c1d0 addresses the nine bytes ErrorCode. This conflicts
  with reading the catalogue's h2 SlabIndex match as unique type identity.
  At 0x6496098 the 8/8 method at 0x475bb10 references None and Some and
  calls 0x475b530, which references Io and Ssl. These support an optional
  cause. Neither auxiliary body receives credit.
* The ErrorCode reference anchors the unique .rodata sequence
  `ErrorcauseErrorCodeIo`. Its preceding two five-byte labels and the
  two tables resolve offsets 31, 100, 67 and 107 without consulting
  the measured displacements. The [linked peer](../RE-002-node115-openssl-error-link/)
  at 0x5d01740 supplies shared code, DebugStruct field slot and closing
  delimiters. The earlier alternate peer at 0x14cafa0 leaves 14 differing
  bytes when all its destinations are used.
* The verifier applies seven PC32 and one GOTPCREL signed fields with
  addend -4 to the original zero-field compiler image. It checks actual
  .eh_frame records against the common pcrel/sdata4 CIE and follows both
  conditional successors and returning calls through all 57 instructions
  of the measured body. Every single-byte low-bit corruption and all eight
  independent +8 destination shifts fail raw comparison.

## Provenance and limits

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) agree
with four unversioned z_vendor/openssl paths. The compatible source is
openssl 0.10.73 in the native-tls 0.2.14 CGU, rustc 1.95.0 Linux x86-64,
ThinLTO opt-level 3 with overflow checks. This replays saved licensed
compiler output from Wave 3 bodies.bin offset 80021. No fresh compilation.
The [log](offline.log) includes lock checksums. See the retained
[OpenSSL license](../RE-002-node115-openssl-error-link/OPENSSL-LICENSE),
[Apache terms](../RE-002-node115-openssl-error-link/LICENSE-APACHE) and
[native-tls license](../RE-002-node115-openssl-error-link/NATIVE-TLS-LICENSE-MIT).

Wave 3 locked openssl-sys 0.9.118. The [connector study](../RE-002-node115-openssl-connector-link/)
found 0.9.109 better matches lib.rs 145:14. This formatter has no direct
libssl call and cannot discriminate those builds, prove a historical pin,
exclude local edits or establish private behavior. Dynamic provider bytes,
helper implementations and whole-ELF equivalence remain open. Next test
the ErrorCode method with its own source relocations before assigning ownership.

## Static replay from repository root

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-openssl-proof
python3 "$p/verify.py" > work/ossl-replay
diff -u "$p/offline.log" work/ossl-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --emit to regenerate linked.bin. Log header records local versions.
