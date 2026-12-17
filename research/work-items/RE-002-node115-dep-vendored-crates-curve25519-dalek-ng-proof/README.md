# RE-002 #3929 · curve25519-dalek-ng at the #115 registration boundary

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `62fe650d5511418f728c99268d5384e4e148f543`. Static analysis only.

## Caller reconstruction

The [staking handlers](../RE-010-node115-staking-handlers/README.md) identify
arm 16 as RegisterValidator. [boundary.txt](boundary.txt) follows its call
at 0x2c070bc through GOT slot 0x64e7868 to 0x36c8a10. The handler uses two
different checks on a normal CFG path.

* At 0x36c8bee it calls CompressedEdwardsY::decompress. A zero tag at
  rsp+0x40 branches to 0x36c90f2, which stores the word 0x98 through the
  pointer saved at rsp. Other branches share this destination.
* From the nonzero fallthrough a path reaches 0x36c8e3f. Slot 0x64e2140
  resolves to the 467-byte wrapper 0x169bd50. AL different from 4 branches
  to 0x36c90fd and stores 0x9a through the saved pointer. A 4 continues
  at 0x36c8e51. No final transaction outcome is inferred.

The wrapper directly calls Scalar52::from_bytes_wide and pack, then
0x169bb20. Its epilogue preserves AL. The latter 550-byte FDE tests the
second 32 bytes of its RSI input via Scalar::from_canonical_bytes and
copies the first 32 for decompression. A scalar tag other than 1 or a zero
point tag returns 2. The continuing path calls vartime_double_base::mul,
the **subtraction** binding at 0x1690f30, then mul_by_cofactor. Four calls
through RBX reach field multiplication and two through R15 reach ct_eq.
The first comparison result is saved in EBP. The second is ANDed with
BPL and passed through the 11-byte low-byte identity helper at 0x5cae3f0.
The final AL is `2 + 2 * ((first & second) == 1)`. This connects the
[prior operator disambiguation](../RE-002-node115-curve25519-link/README.md)
to a concrete native consumer. It is consistent with a signature check.
The original caller crate, message construction, private changes and error
enum names remain unknown.

The verifier checks the indexed FDE start, extent and CIE pointer against
.eh_frame, decodes the five caller/helper bodies and follows normal direct
branch edges from their entries. Calls fall through, indirect jumps stop,
and saved register tracing assumes the Linux AMD64 ABI. The 18 selected
call sites include 14 calls into nine distinct curve bodies. RIP slots
require type 8 RELATIVE records. Changing the subtraction displacement
by -8 in a copy selects a real adjacent decompression binding and fails
the call check after re-decoding. No loader, exception edge or runtime
reachability claim is made.

## Source and build limits

[Vendor inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) agree
with four unversioned .rodata paths, first offset 0x43dd97. No matching
z_forks directory string was found. This cannot exclude vendored edits.
The .comment leads are rustc 1.95.0 and LLD 22.1.2.

[build.txt](build.txt) records the 13 public archive hashes selected from
[sv1](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock). The probe
builds BSD-3-Clause curve25519-dalek-ng 4.1.1 with defaults (std, u64_backend),
subtle-ng 2.5.0, release optimization and overflow checks. This is an
isolated reference build. No upstream sources or compiled objects are shipped.

All 23 earlier linked bodies (21,445 bytes) recheck against the ELF.
The fresh release rlib reproduces 21 unlinked section hashes by symbol
role, ignoring Rust hash suffixes. With the previous packet's destinations
and 244 checked offset/type/addend triples, all 17,595 bytes match without
masks. Destination selection is inherited, including the subtraction
operator distinction. The release sqrt_ratio_i is 1,026 vs 1,507 bytes
and vartime_double_base::mul is 2,231 vs 2,343. Their linked identification
depends on prior evidence. This replay does not establish unique source,
the original Cargo graph or exact flags. No new implementation windows or
gate changes. Coordinator leads are the two caller FDEs above, still
without source matches.

## Evidence

Test results on Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU ar
and rustc 1.95.0 follow. Run at checkout root with the FDE index present.
For a cold archive cache use `rebuild.py --fetch` once to download only
locked public archives into work/dalek. Cargo always builds offline with
two jobs. Both output comparisons and the corruption control passed.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-curve25519-dalek-ng-proof
make doctor
make verify
python3 -B "$P/verify.py" >work/curve-boundary.txt
cmp "$P/boundary.txt" work/curve-boundary.txt
python3 -B "$P/rebuild.py" >work/curve-build.txt
cmp "$P/build.txt" work/curve-build.txt
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
