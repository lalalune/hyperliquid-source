# RE-001 #3929 · SideMap token writer at 0x52f7640

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e0a3a50611. S3 residual with empty attribution. Does this writer
encode a two-element array in the caller's tokens field?

## Observations

The [checker](check.py) reads FDE 0x13416e0 in .text, covering
[0x52f7640, 0x52f7839). The next indexed start is 0x52f7840.
In caller 0x5a27f30, the named path loads six bytes at 0x93a900
(`tokens`) at 0x5a27fac, then calls 0x57cf860. The paths join at
0x5a27fc6 where the input to the newtype writer is the seven bytes
`SideMap` at 0x91b3d1. The call at 0x5a27fdd targets this FDE.

* The name-length check at 0x52f765e and two XOR comparisons select
  `_ExtStruct` only for an exact ten-byte match. Its error arm at
  0x52f774e references the 21 bytes `expected i8 and bytes` at 0x915f84.
  The seven-byte caller bypasses it.
* The config byte at +12 selects the buffered path for mode 2. The
  direct write at 0x52f76af stores 0x92 (MessagePack fixarray of two).
  Loads at 0x52f76de and 0x52f76fb use offsets 0 and 8. Calls at
  0x52f76eb and 0x52f7709 both reach 0x531f560, whose 0x531f635 calls
  0x57d00b0. The second call depends on first-element success. The
  tuple ends at the 0x52f771d call to 0x5324f50.
* The growth path calls 0x5963650 and 0x5963a10. The checker resolves
  both deallocation references through GOT 0x64df4a0 to 0x635de30
  and verifies the unwind PLT symbol.

## Interpretation and comparison

The compiler symbol identifies rmp-serde's serialize_newtype_struct
implementation of the serde_core Serializer trait. The registry owner
is foundation, vendored-crates. [pair.rs](pair.rs) models the argument
as an array of two transparent unsigned wrappers. The precise source
type, units and side convention remain unknown.

[build.sh](build.sh) uses the locked RE-006 TWAP dependencies with
rustc 1.95.0, optimized checked arithmetic, ThinLTO, two codegen units
and import limit 100. In disposable copies it exposes FallibleWriter,
inlines tuple construction and marker writing, specializes the existing
rmp 0.8.14 array-length function under a second name for tuple headers,
and keeps dynamic lengths and tuple elements out of line. These are
probe settings. With the same settings plain u64 elements gave 505
bytes but 21 differences outside fields in the extension error path.

[Raw compiler bytes](objects.bin) and [comparison records](records.json)
retain 474 raw matches of 505 and all 469 fixed bytes. The only fields
are six PLT32, two GOTPCREL and one PC32, four bytes each with addend
-4. The checker also compares 16 decoded CFI rows and 16 LSDA bytes
at 0x3a24f4, then rejects each of 505 code mutations, 16 LSDA mutations
and one truncation. See [offline output](offline.log).

Of four direct helpers, three match outside their own object operands.
The 316-byte element helper still differs at offset 171. No helper,
caller, literal storage, linked relocation, vtable, physical unwind or
identity credit. Next check the other SideMap specialization at 0x52f0a10.

## Reproduce

Linux AMD64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU
readelf 2.42. Static only. The checker adapts the borrowed pair and
float-vector probes. Capture uses --record, registration --register
followed by make catalogue. Replay ignores compiler name disambiguators.

```sh
set -e
p=research/work-items/RE-001-node115-token-side-map
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/token-a work/token-b; do
    python3 -B "$p/check.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
