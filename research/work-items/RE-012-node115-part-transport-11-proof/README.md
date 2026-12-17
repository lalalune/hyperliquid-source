# RE-012 #3911 · transport 11 · caller termination

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout dbfef03b4128120ac8ef111e7b7d9f4e9839f319. New Rust is MIT.
Question addressed here is what follows a successful original-case writer call,
including an empty primary map and the exact two-byte capacity boundary.

## Observed in the ELF

[Raw replay](offline.txt) gives virtual addresses, bytes, Capstone x86-64 Intel
instructions and unmasked body digests. The verifier checks the common zR CIE
and PC-relative FDE fields in .eh_frame against the indexed starts and sizes,
decodes both ranges completely and follows selected direct edges. It uses
no inferred seeds. In the 5470-byte caller at 0x2e7a850 the equality edge at
0x2e7b143 leads to 0x2e7b9bb. RDI loaded from [rsp] goes into RDX, R14 and
RBX become RDI and RSI, and ECX takes the byte at [r12+0x21]. The call at
0x2e7b9ca targets the 2238-byte writer at 0x2e77070. Zero at [rdi+0x28]
branches to the pop/return sequence at 0x2e77874 without touching output.

After return the caller reloads [rsp], subtracts descriptor length (+16)
from capacity (+0) and branches unsigned below-or-equal to one. This path
passes 2,1,1 in EDX,ECX,R8D to 0x2e8dbe0, reloads descriptor and length,
then rejoins the direct path at 0x2e7b9e7. Both load the current pointer
(+8), store little-endian 0x0a0d at pointer plus length and add two to length
before the next call. No intervening test skips the store on empty output.

## Interpretation and limits

The [existing logical relation](../RE-012-node115-logical-header-writer/README.md)
supplies map, casing, vector and successful reserve assumptions. Under those
conditions this caller adds one blank line after all lines. Previously the
dependency-free no_std lib.rs provided only append, tested by frozen_cases.rs.
The block/ no_std crate depends only on that writer by path. append_block
withholds two bytes from append and translates its capacity total. When even
the suffix cannot fit, the writable region is empty so no lines can be written.
An initial in-place implementation passed its Rust tests but make verify
reported "Packet file digest mismatch: ../../../src/node115-http-header-writer/src/lib.rs".
The prior manifest pins source and Cargo files. Restored them unchanged. With zero or one spare byte the fixed buffer refuses atomically
in block/tests/block.rs where native Vec would attempt growth. This is host policy.
The probe compares the new operation with previous line output plus the decoded
store for two map sizes and both flags. It isolates the suffix, assuming the
prior line relation. Tests separately check literal content, prefix and tail.

No claim about reaching the equality branch for particular requests, earlier
header edits, alternate paths, allocator failure, cleanup at 0x2e811c0 or ABI.
No captured execution, compiler identity or new registration. Catalogue entries
node115-vendor-2e77070 and node115-i3929-hse-2e7a850 already cover the ranges.
Next trace the producer of the compared pair at 0x2e7b136..0x2e7b143.

## Evidence

Change types: non-ui

Test results: Run from repository root with Python 3.11+ and versions in
offline.txt. Both profiles passed 46 original and three new tests each.

Proof of change: With prefix 21 and no rows the old result stays 21 and the
new result is 210d0a. Three independent in-memory bit flips in real caller
bytes must fail specific checks after artifact authentication.

Runtime logs: [offline.txt](offline.txt) and [tests.txt](tests.txt).

```sh
p=research/work-items/RE-012-node115-part-transport-11-proof
mkdir -p work
python3 "$p/verify.py" >work/t11-replay
diff -u "$p/offline.txt" work/t11-replay
for d in src/node115-http-header-writer{,/block}; do
for mode in '' --release; do
  cargo +1.95.0 test -j2 --offline --locked --manifest-path "$d/Cargo.toml" --target-dir work/t11target $mode -q || exit 1
done
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
