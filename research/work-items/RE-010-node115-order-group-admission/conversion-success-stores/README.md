# RE-006 #3915 orderbook — conversion success stores

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 176dbc34ef107bce22a5f15981c10dd9b78cb96e. Non-UI static
observation and bounded Rust reconstruction.

## Reproduce

From repository root with Python Capstone, GNU readelf and rustc 1.95.0
run `bash research/work-items/RE-010-node115-order-group-admission/conversion-success-stores/check.sh`.
[Offline log](offline.log) includes FDEs, selected VA bytes (file offset
VA minus 4096), versions, debug/release Cargo.lock builds and Clippy.
Only local Rust and analysis tools execute.

## Evidence and comparison

Previously Conversion supplied an opaque image. The exchange trading
model explicitly zeroes inactive bytes. Here Converted::success in
src/node115-order-group-admission/src/conversion.rs preserves the
actual writes including inactive lanes on initialized synthetic buffers.
At 0x59318bc the call into 0x517b760 returns status in memory and
0x59318d6 copies the 72 bytes starting at +8 on success.

0x517ba64 bypasses 0x593d920 for kind 2, leaving the first nine
input bytes intact. Otherwise the helper supplies eight replacement
bytes and input +8 survives the overlapping reload at 0x517baaa.
0x517bb8a inverts side and the following shift extracts that ninth
byte. After the indirect check at 0x517bf0e, unsigned step <= raw size
becomes the first qword. The remaining prepared offsets are lots +8,
variant +16..26, price +32, asset +40, side +48, reduce +49 and
tag plus 16 bytes +50..67 even for an absent ID. No success store
targets prepared [26,32) or [67,72). No domain meaning assigned to
inactive bytes.

The replay seeds live registers and spills by manual dataflow, then
decodes actual store and caller-copy operands. Seed 3915 spans three
kinds, two sides, two reduce flags, two ID tags and three lot counts.
72/72 full images matched per profile, including scratch, and 11/11
re-decoded displacement corruptions differed. The initial replay
miscounted the displaced stores as ten, corrected to eleven after
including the vector store. Rust tests feed the results to admit
including wrong-side and reduce failures.

## Limits

Conditional on successful checks, not a reachability assertion for
each fixture. No captured execution, complete helper or relocation
closure, compiled comparison, normalization, registration or gate.
Next derive price and size quotients, including trigger helper failures.
