# RE-001 #18078 · DCtx allocation failure and claim cleanup

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 504e51cc9ddaea02a126e6725826e4251cdb4758. Static observations
and ABI inference only. Reviewed #18079 at 03978b819215ade590a6aa798410ffb2196954fd
as a diff. No candidate code or captured executable ran.

## Reproduce from repository root

Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, assertions enabled.

```bash
set -eo pipefail
d=research/work-items/RE-001-zstd-decompress-cache-115/i18078-factory-failure
python3 "$d/check.py" | diff -u "$d/claim.log" -
{ PYTHONPATH=tools python3 "$d/model.py"; python3 tests/test_zstd_decompress_cache_115.py; } | diff -u "$d/model.log" -
(cd "$d" && sha256sum -c SHA256SUMS)
```

## Evidence and comparison

The parent record identifies the calls. This replay adds the actual exception
dispatch and distinguishes failure outcomes. claim.log gives unmasked bytes,
body hashes and instructions for 3/3 complete FDEs at link-time VAs. The
header lookup is checked against each FDE's own PC and extent. The claim
CIE at .eh_frame+0x730230 uses zPLR with signed PC-relative 4-byte L/R.
LSDA 0x429da1 omits LPStart and type table, so offsets use the hot FDE
start. All four call rows decode as ULEB128 with action zero. Only the two
DCtx calls select cleanup +0xf3. Picker and seed calls have no landing pad.

* Normal allocation failure assumes malloc@plt (0x63f0b30) returns zero.
  RSI preserves RAX at 0x628c0bf. JE 0x628c1b9 skips initialization and
  returns zero. No exception is needed.
* After successful self-to-zero CAS at 0x61c1e61, empty slot call 0x61c1e90
  stores even zero at +0 and -1 at +8, then jumps to 0x61c1e72. Output
  becomes (null, index). No +16 store occurs on return. A second claimant
  before release takes JNE 0x61c1ee5 and gets (factory result, -1).
  A nonempty winner bypasses creation entirely.
* Conditional unwind only. Both calls map to 0x61c1f03, then 0x61c1dec.
  Output was initialized to (null, -1) before CAS. Cleanup skips free
  on null and resumes via 0x61c1e05 (cold LSDA 0x429dba). Neither cleanup
  nor normal return performs the immediate rollback proposed in #18079.
  These rows do not establish that malloc can throw through the factory.

Before this check the Python exception report left native retry timing
unresolved. model.log reproduces both immediate retries at index -1 and
94 passing existing tests. Only the null return carries a shared index back
to the caller. The Python exception has no returned holder. Permanent loss
cannot be inferred from two claims. Next trace indexed release after null.

Four one-bit displacement corruptions in memory are rejected independently
of the input hash. No Rust build, normalized comparison, relocation closure,
runtime failure frequency, new byte registration or gate requested.
On the unchanged base make doctor passed. make verify failed with
`Packet file digest mismatch: src/node115-frame-stream/src/lib.rs` and
make catalogue-check failed at tools/byte_progress.py:390 with
`Comparison evidence must be hash-pinned`. Neither file nor shared
registry is in this change. Combined checks remain with the coordinator.
