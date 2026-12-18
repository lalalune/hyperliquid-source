# RE-001 #3929 · sysinfo CPU and process switch sections

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation dependency data, ea08a19031 with the map-switch comparison.
Can one build supply the switch inputs referenced by nine functions
previously matched by separate linkage and census packets?

## Evidence

The [sysinfo 0.29.11 workspace](../RE-002-node115-sysinfo-start-link/probe/)
builds all nine unlinked bodies. [Records](records.json) give ELF VAs,
lengths, consumer symbols and hashes, and references as offsets within
the code, offsets within the data and raw LEAs. The [linked
words](linked.bin) are in order of increasing VA, which equals file
offset in .rodata. The total of 4,056 bytes comprises 3,928 vendored,
64 rust-core and 64 rust-std bytes.

* CpusWrapper::refresh at 0x5caf9d0 selects nine bases in the 3,000
  bytes at 0x94a8f8. The second LEA selects +512 and the third +1108.
  Ordering all bases by address yields 128, 48, 17, 15, 8, 6, 16, 39
  and 473 words. The last subtable starts at 0x94ad4c with bytes
  `e7 7f 36 05` reaching 0x5cb2d33.
* The adjacent 212-byte process sections at 0x94ba88 and 0x94bb5c
  belong to distinct functions at 0x5cb63b0 and 0x5cb7c10. The two
  32-byte iterator inputs at 0x94bd60 and 0x94bd80 also have different
  consumers. The read_until instance at 0x5ccc210 uses 0x94bef8.
* Rayon's ThreadPoolBuildError::is_unsupported at 0x5bc0600 uses a
  four-word table at 0x9401f4 followed by 122 words at 0x940204.
  The first targets are 0x5bc061e and 0x5bc064a. The std current_exe
  and backtrace callback inputs at 0x9486f8 and 0x948868 add 48 bytes.

## Implementation and controls

The [replay](sysinfo.py) authenticates the registered source slices.
Seven complete unlinked hashes come from the corresponding linked-code
reports. The two std consumers at 0x5c9a260 and 0x5ca0330 use original
[census](../RE-002-node115-thinlto-std-vendor-census/census.json)
slices, including the latter before partial placement.

The [comparator](../RE-001-node115-decoder-switch-rodata/tables.py)
requires whole symbols matching registered .text FDEs outside zero
four-byte object fields of types 2, 4, 9, 41 or 42. Each PC32 LEA
to the input must give the same aligned VA. Every word comes from a
local PC32 relocation on a zero field. Subtract the cell VA from
the sum of consumer VA, symbol offset and addend. Check all destinations
from their respective subtable bases with Capstone and GNU objdump.
All 1,014 words match without data masks. Using one base per input
misdirects 748 words. The [offline log](offline.log) records invalid
instruction starts, ±4 shifts and one-bit changes at first, middle
and last bytes. Overlapping data windows are excluded.

## Reproduce

Linux x86-64, Python 3.12.3, GNU binutils 2.42, Capstone 5.0.7,
rustc 1.95.0 (59807616e, LLVM 22.1.2). From repository root use
two fresh directories with the probe's locked dependencies cached.
The [compile script](../RE-002-node115-sysinfo-start-link/compile.sh)
uses the release profile, saved temporary objects and offline Cargo.
No captured or built executable runs.

```sh
p=research/work-items/RE-001-node115-sysinfo-switch-rodata
for out in work/cpu-first work/cpu-second; do
    CARGO_BUILD_JOBS=5 CARGO_TARGET_DIR="$PWD/$out/sys" bash research/work-items/RE-002-node115-sysinfo-start-link/compile.sh
    python3 -B "$p/sysinfo.py" "$out" > "$out/replay"
    cmp "$p/offline.log" "$out/replay"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Initial registration used `--discover --register` followed by
`make catalogue`. Default replay restricts the search to the listed
consumers. Prior linkage comparisons supply independent checks.
Only the declared table bytes at observed placements receive credit.
Other constants, calls, vtables, unwind and original layout generation
remain separate. No gate change. Next check the surviving CPU literals.
