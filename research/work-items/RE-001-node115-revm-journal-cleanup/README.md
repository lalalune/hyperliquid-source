# RE-001 #3929 · REVM journal destruction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6b6b0126a8. Foundation allocation, dependency rust-core.
Which field is dropped by the cleanup at 0x5be7dd1? S3 unwind index
120885 has empty attribution. All coordinates are original ELF VAs.

## Evidence

In the constructor FDE 0x5be7910..0x5be7dff (also examined in
RE-021-blake2b-lookup-115) the instruction at 0x5be7dc9 passes rsp+0x2e0.
The direct call reaches 0x5be7360..0x5be7569. The first two calls
operate at offsets 0xc8 and 0xf0. The inline loop advances 80 bytes,
frees a vector with 32-byte elements and calls slot +32 through the
pointer at +24 of each element. The first argument points at +48.
Other allocation release strides include 88 and 20 bytes.

A public revm-context 41.0.0 JournalInner with JournalEntry yields
the entire drop body and the same helper graph. This supports state
and transient storage at 0xc8 and 0xf0, an inline Vec of Alloy logs,
journal entries at stride 88 and a final Vec of addresses. On unwind
the emitted calls include Vec<Log> cleanup at 0x5be7740, Log cleanup
at 0x5be7120 and WarmAddresses at 0x5be7830. The latter reaches
0x5be8180. The distinct 255-byte table drops are identified by
compiler references from the parent, including its repeated call
to 0x5be7e90, and from WarmAddresses. Neither receives new credit.

## Reproduce

Linux AMD64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e), LLVM 22.1.2. Run from repo root with
the Wave 3 lock cached and bytes 1.11.1 cached from Wave 2b.
Only static analysis and offline compilation are performed.

```sh
set -eu
p=research/work-items/RE-001-node115-revm-journal-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/journal-a work/journal-b; do
    python3 -B "$p/replay.py" --check "$out" > "$out.log"
    diff -u "$p/offline.log" "$out.log"
done
CONTROL=1 bash "$p/build.sh" work/journal-control
python3 -B "$p/control.py" work/journal-control | diff -u "$p/control.log" -
```

The probe takes the address of the standard drop glue. build.sh
copies the existing Wave 3 probe into the output directory. Cargo
updates only bytes offline and the script verifies the full lock
delta. The control uses the unchanged Wave 3 lock. Both use ThinLTO,
eight probe units, overflow checks and tikv-jemallocator. No original
workspace or unique compiler profile is inferred. For initial capture
run --record and then --register in separate build roots before
make catalogue. The register path checks the full registry for overlap.

## Results and limits

Two builds reproduce objects.bin and records.json. For the one new
FDE 469/521 bytes match raw, 445/445 outside 19 four-byte object
relocation fields and 44/44 LSDA bytes. The unchanged bytes 1.12.1
control also produces 521 bytes but differs at seven unmasked positions.
At +0x40 its first load obtains a value from +48. The target and bytes
1.11.1 take the address at +48 using LEA after loading two other fields.
The distinction is material to the indirect drop ABI.

The eight additional helper FDEs total 1,599 bytes, 1,508 raw equal,
1,479/1,479 outside 30 relocation fields and 96/96 LSDA bytes.
The verifier follows the compiler symbol of each direct drop call
and checks repeated edges, the GOT addends and unwind PLT import.
It rejects changed opcodes, lengths, every redirected field and
mutated exception tables. No address substitution is applied.
Dynamic Bytes vtables, allocator and panic bodies, Arc slow release,
full CFI, the rest of the constructor and component identity remain
open. Next compare the enclosing context constructor at 0x5be7910.
