# RE-001 #3906 · Foundation · alternate debug file path selection

Linux x86-64 node #115, linked ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet replay base `989d665b6bf56d0d1cff0bdaa12b744fb720b766`. MIT. Non-UI.

How does Mapping::new_debug use DebugAltLink.filename and expected_id
before candidate validation? RE-001-node115-part-foundation-20-proof
established the split and equality check and explicitly left path selection
open. The altlink child depends by path on node115-elf-build-id. Its tests
exercise the split and comparison. There is no production Cargo attribution.
This change adds only this report, verify.py, offline.log and MANIFEST.sha256.

## Observations

The log gives raw x86-64 instructions for the paths below. The authenticated
FDE at 0x13cc970 covers [0x5c83460,0x5c84111). On the NUL edge at
0x5c83722 the caller saves index i at frame -0x48, the remaining length
N + ~i at -0x128 and base+i+1 at -0x120. A zero i or first byte other
than 0x2f branches to 0x5c83a25. Otherwise 0x5c839ec passes base and i
to the metadata slot shared with 0x5c83d09, resolved through .rela.dyn.

* Tag 2 calls io::Error drop at 0x5c83a1b and jumps to 0x5c83dc4.
  For other tags, ([frame-0x378] & 0xf000) != 0x8000 takes that same edge.
  The mode field lies 0x38 bytes into the result. At 0x5c83dc4 the caller
  supplies the saved suffix pointer and length to locate_build_id, with
  result storage at -0xa0.
* On equality and successful allocation, memcpy at 0x5c83b1f copies i bytes
  from the original base. Stores at -0xa0/-0x98/-0x90 supply i, destination,
  i. This path jumps over locate_build_id to 0x5c83de5.
* At the join, 0x8000000000000000 exits this selection via 0x5c83779.
  Otherwise -0x98 and -0x90 supply the candidate mapping call. The logged
  successful branch proceeds through Object::parse and Object::build_id.
  A separate path after canonicalize failure drops the error at 0x5c83ac1
  and jumps to 0x5c83dea. That edge bypasses the suffix lookup.

## Placement test and inference

The mode test is consistent with accepting a regular file. For absolute
names, metadata failure or another file type selects a build-ID lookup
using the binary suffix. An accepted absolute name omits the separator
and suffix. The trace does not imply retry after mapping failure.

Coordinator candidate `node115-thinlto-5c83460` in dep-rust-std.json.
The verifier checks the retained sv1 census body and the later constant
references body against their source hashes. It reads the installed
1.95.0 libstd archive's Mapping::new_debug relocations with objdump -r.
The non-LTO layout differs. The explicit correspondence hypothesis pairs
PLT32 calls in order within three regions, from first metadata to second
metadata, second metadata through locate_build_id, and the later mmap
through the call preceding bcmp. The corresponding ThinLTO offset ranges
are [1422,2219), [2219,2430), [2430,2674). Intervening DWARF work in
the archive is excluded. This is a bounded alignment inferred after
inspection, without claiming identical object layouts.

Each symbol must select one disjoint registered std window after stripping
the LLVM suffix. Each predicted field uses S + A - P with the retained
-4 addend and a zero initial field. The verifier reads actual DWARF32
pcrel signed starts and ranges using the index as a locator and checks
complete peer body hashes and differences against registered masks.
Only mmap has residual peer differences (22 bytes). No target operand is
used in the calculation. No code is patched or newly compiled for placement.

Before, 3184/3249 bytes matched raw with 65 differences in 19 fields.
All 36 bytes of nine predicted fields agree, explaining 30 differences.
The unchanged body still has 35 unexplained bytes in ten fields, listed
in offline.log. Each of nine one-bit corruptions of the measured input
must fail only its own field comparison. Call sites must also be decoded
instruction boundaries on the logged branch walks. Calls fall through,
with no exception edges or exhaustive feasibility claim. No new window,
gate, full relative path reconstruction or linked executable is claimed.
Next check the remaining cold path references against compiler symbols.

## Offline replay from repository root

```sh
p=research/work-items/RE-001-node115-new23-child-foundation-033-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/033-replay.log
cmp "$p/offline.log" work/033-replay.log
NODE115_CAPTURE="$PWD/artifacts/node/115/hl-node" CARGO_TARGET_DIR=work/033-alt cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-elf-build-id/altlink/Cargo.toml --test altlink -- --include-ignored --test-threads=1
```

All three tests passed including captured_note_mutations. No capture ran.
The log records Python, Capstone, pyelftools, compiler and binutils versions.
On 8833ec0d4ced1464d27f3c704c078e0b3067a8c1 make doctor passed. make verify failed in verify_packets on an unrelated
digest mismatch for src/node115-frame-stream/src/lib.rs after an earlier
timeout. Initial main f9da05f51bbdb6ffc24375b003743eac78660f8a failed
on src/node115-agent-erase-state/nonce.rs. The earlier optional rebuild
below failed offline because base64 was absent from the local index.
The proof uses retained compiler outputs and requires no fetch.

```sh
CARGO_TARGET_DIR=work/033-build RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j2 --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml
```
