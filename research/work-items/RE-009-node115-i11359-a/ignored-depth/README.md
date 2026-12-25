# RE-009 #11359 · Depth of ignored fields in the ABCI restart map

Storage / serialization. Linux x86-64 artifacts/node/115/hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision cbc21224b0e8d0b3aa2f99e3fc4aa5f7b36b9afe.

## Evidence

The previous scalar packet did not exercise recursion. offline.log binds
three full FDE digests and selected instructions to ELF virtual addresses.
At 0x26a3897 the loader writes 32 to stack +0x42 and passes stack +0x20
to 0x1b44f30. The outer map decrements reader +0x22 at 0x1b45093.
At the first unknown key the call at 0x1b451e7 therefore has 31 left.

The low nibble gives a fixed count. Signed table entries dc through df
reach 16/32-bit array and map counts. Rotate or byte swap precedes the
depth check. A short count exhausts input and writes 1 at 0x19cce71.
Even a zero count requires decrementing depth. A result of zero reaches
0x19cd0a2 (8) before any child. Thus at most 30 more containers fit.
With 30 wrappers, a scalar fits, an empty map fails, and a truncated
map32 header still reports a data read error.

A map recurses twice per pair at 0x19ccc2b and 0x19ccc47. An array
recurses once per element at 0x19cccab. Child errors copy out via
0x19cccdf or 0x19ccf63 without the success increment at 0x19cccd1.
Success restores the budget for siblings. The outer map tests 9
and routes other tags to cleanup. No reuse after failure is assumed.

## Reproduce

From repository root with make fde-index available and populated, Linux
x86-64, Python 3.12.3, Capstone 5.0.7, Cargo and rustc 1.95.0.
The script uses the sibling ignored-scalars lock and offline dependencies.
Only newly compiled Rust runs.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/ignored-depth
bash "$p/run.sh" >work/depth.results
cmp "$p/offline.log" work/depth.results
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

depth.rs independently projects the container subset and compares its
tag and next byte with rmp-serde 1.3.0 IgnoredAny set to depth 31.
The earlier scalar packet establishes the numeric helper linkage.
Expected tags come from the target branches above. The log includes
sample hex, tag, projected consumed length and observed next u8,
plus hashes of all inputs and work/i11359-depth/cases.log.
Initial map wrappers using nil as a key produced tag 8 with a projected
next byte c0 and no decoded u8. Nil cannot witness position via u8.
The final wrappers use positive 07 so this boundary must return Some(7).

## Results and limitations

4576/4576 passed including both failure positions in map pairs, every
fixmap and fixarray count, incomplete wide counts, maximum declared
counts with missing children, sibling restoration and 48 depth errors.
The next byte is a position witness, not a direct measurement of the
library cursor. The projection is restricted to these markers and
starts after key selection. No captured execution, full snapshot,
compiled identity, masks, new registration or gate. Next trace the
extension type byte and payload shortage at the same depth boundary.
Certificate validation and recorded-root replay remain open.
