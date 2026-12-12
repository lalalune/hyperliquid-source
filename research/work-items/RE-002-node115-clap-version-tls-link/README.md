# RE-002 · clap version output and ThreadId TLS

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reconstruct the [registered function](windows.json) at 0x1639750.
The [locked clap build](../RE-002-node115-clap-usage-link/README.md)
reproduces the archived [compiler section](source-code.bin).
Before linking 2,007 bytes match. All 2,329 [linked bytes](linked-code.bin)
match without masking. The [report](linked-comparison.json) preserves
84 fields, independent addresses, controls and 136 LSDA bytes.

## ThreadId evidence

The std object references the same eight-byte current thread ID
as both initial-exec loads in the parser. A disjoint 684-byte
standard library section has a unique FDE at 0x5c80370, where
the same compiler symbol uses a different destination register.
The complete shape with all its fields applied agrees there.
Its GOTTPOFF at offset 61 gives a signed displacement of −1,056.
The parser's offsets 38 and 93 are excluded from the witness reader.

Verify both register encodings with GNU as 2.47 and the Rust
1.95.0 bundled LLD 22.1.2. The two input loads are compiler bytes.
Construct a link-only fixture with the same PT_TLS file size 2,848,
memory size 4,480 and alignment 16. At offset 3,424 the linker emits
the predicted local-exec instructions. Offset 3,432 changes both.
All six malformed inputs fail, including three other relocation
kinds, an invalid addend, an opcode change and a dirty operand.
At each caller site the unrelaxed word differs in six bytes, the
opposite sign in four and the previous aligned slot in one.

Two additional FDEs at 0x5caaba0 and 0x5cab980 corroborate the
TLS register and offset. In each, verify the paired RIP-relative
load and atomic compare-exchange, increment, retry edge, branch
to the uniquely placed ThreadId exhaustion helper and store via
FS. Both loops identify the same separate counter at 0x6500050.
The disjoint helpers receive no coverage here.

## Other placements

* Nine unique std sections identify stdout, lock, buffer and panic
  helpers. Thirty-five fields use 1,131 separate sites in 149 FDEs.
* Check the stdout adapter vtable, adjacent Location and contiguous
  error strings. A merged format has 16 occurrences but only one
  begins after a null terminator. Two sysroot Locations are unique.
* Place the four vectors inside the pool bracketed by a complete
  merged literal and a disjoint reference to a four-byte constant.
  Use the aligned sequence of 11 compiler sections ending at
  0x162c890 to distinguish the local Display method.

## Verification

[Replay](rebuild.py) applies 43 PC32, 23 GOTPCREL, 16 PLT32 and
two GOTTPOFF relocations before reading the measured code. All
84 field perturbations fail in 87 bytes combined. All 195 alternate
placements fail in 646 bytes combined. A one-byte shift fails.

```sh
p=research/work-items/RE-002-node115-clap-version-tls-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir work/clap-vendor
python3 -B "$p/rebuild.py" --objects work/clap-vendor/target/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_rust_vendor_wave5_census_115 -v
```

Two offline builds reproduced the hashes. Separate checks verified
the registry identity against a1b5a7fa6, source and target hashes,
all fields including signed TLS immediates, and disjointness. The
six Wave 5 tests passed. Neither the captured node nor the TLS
fixture was executed.
