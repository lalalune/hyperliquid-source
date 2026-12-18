# RE-001 #3929 · String key validation during owned row collection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 591b08e54d. Exchange allocation, rust-alloc. What does the open
Vec collector under [try_process](../RE-010-i3919-exchange-l1map-try-collect/README.md)
actually validate?

## Evidence

ELF VAs, exclusive ends. The verifier decodes the direct call from
0x50fa520 at 0x50fa58a to the complete S3 FDE 0x5ba6e50..0x5ba73b2.
Both 0x5ba6e75 and 0x5ba70da call 0x543f090. Its ring loop compares
the length word at row +16 to 100 at 0x543f125 and branches above.
The tree path reaches a comparison with 101 at 0x543f207 and branches
above or equal. The successful row moves a String and the byte at +24.
An overlong key is released if allocated. The error tag is 0x158.

The comparison supports a **100-byte inclusive key bound**. The earlier
try_process probe used an eight-byte value stand-in. The byte load
narrows that inference without establishing a nominal type. This packet
does not assign an action name to the outer executor.

## Implementation and comparison

[vkeys.rs](vkeys.rs) adapts the MIT [vote fold probe](../RE-010-i3919-exchange-vote-fold/probe/exch/src/lib.rs)
to collect a Vec with tikv-jemallocator. Its opaque error destructor
permits unwinding. It does not implement the release at 0x5630000.
The threshold 225 build gave a 1,211-byte collector. Threshold 275
produced 1,378 bytes with a separate 417-byte cleanup path.

| Start | Function | Raw equal | Equal outside fields | Equal LSDA |
| --- | --- | --- | --- | --- |
| 0x5ba6e50 | Vec SpecFromIter | 1,293/1,378 | 1,278/1,278 | 88 at 0x3faf6c |
| 0x543f090 | Map try_fold | 537/551 | 535/535 | 20 at 0x3a881c |
| 0x5b1b8a0 | GenericShunt drop | 397/417 | 393/393 | absent |
| 0x5b272d0 | Vec drop | 114/120 | 112/112 | absent |
| 0x5963a10 | Reserve | 132/142 | 130/130 | absent |

Only the collector receives a window. [records.json](records.json)
preserves offsets, object symbols, helper bytes, hashes and displacements.
All 25 collector fields are four-byte PLT32 or GOTPCREL with addend -4.
Each destination, the allocator and panic GOT addends and the resume
import are checked. The fold at this VA uses tree 0x51e4170 and error
drop 0x5630000. The corresponding functions in the earlier vote fold
probe were bound to 0x2441910 and 0x29ec3c0.

[offline.log](offline.log) records 28 rejected collector mutations
(opcode, truncation, exception table and every field). Rebuilding with
a strict bound instead changes the helper immediates at +0x98 and
+0x17a to 99 and 100. The helper comparison rejects that boundary.

Local dying_next differs at 769 unmasked offsets at equal length.
The verifier checks the target against the [Wave 20 linked body](../RE-002-node115-wave20-mono-link/linked-code.bin)
at offset 312296. Full tree linkage, error destruction, CFI, final
placement and component identity remain open. No gate change.
Next compare the fold reached from the sibling collector 0x5b7f730.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. [build.sh](build.sh) uses the
locked genesis probe for tikv-jemallocator. Both boundary builds
retain ThinLTO objects. No probe or captured executable is run.
Initial generation used --record then --register before make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-vote-key-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/vote-keys-a work/vote-keys-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
objdump -d -Mintel --start-address=0x543f090 --stop-address=0x543f2b7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5ba6e50 --stop-address=0x5ba73b2 artifacts/node/115/hl-node
```
