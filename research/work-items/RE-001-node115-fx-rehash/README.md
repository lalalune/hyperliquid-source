# RE-001 #3929 · Two std HashMap rehash callbacks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b63d786729. Which hash and bucket layouts account for S3 residual
indices 2674 and 2675, both with empty attribution? Foundation, dependency
rust-std with rustc-hash instantiated inside the callbacks. No gate change.

## Observations

All addresses are ELF VAs. File offsets for these .text ranges are VA minus
0x1000. Each range is a complete FDE and a unique occurrence of its body.

| Range, end exclusive | Caller FDE start | LEA into RDX | ECX stride | Call | Raw bytes |
|---|---|---|---:|---|---:|
| 0x155bf30..0x155c0bf | 0x1556cb0 | 0x1556d38 | 80 | 0x1556d50 | 399/399 |
| 0x155c0c0..0x155c245 | 0x1559270 | 0x15592fd | 632 | 0x1559315 | 389/389 |

Both calls go to 0x1542df0. It saves RDX to [RSP+8] at 0x1542dfe and calls
through that slot at 0x1542eea with RSI from RBX and RDX from R13. The
callbacks read the base at [RSI] and index backwards by the corresponding
stride. The first reads pointer and length at bucket offsets 0 and 8, then
a dword at 16. The second reads pointer and length at 8 and 16.

In the two calling functions, LEAs at 0x155723c and 0x155979f select
0x641cc98. Its R_X86_64_RELATIVE addend 0x43acee resolves to the 42 bytes
`/rust/deps/hashbrown-0.16.1/src/raw/mod.rs` followed in the Location
record by line 37 and column 40. This ties these paths to the sysroot
hashbrown. The compiled callbacks alone cannot distinguish that version
from the 0.14.5 and 0.15.2 controls, which both give identical text.

## Interpretation

The two bodies implement RawTable::reserve_rehash closures. The probe models
the keys as (&str, u32) and String. The constant 0xf1357aea2e62a9c5 is the
64-bit FxHasher multiplier K. Both paths include K squared modulo 2^64 and
rotate left 20. The String model adds 255 times K for the str terminator.
The pair model incorporates the additional dword and adds 255 times K squared.
The value arrays in probe.rs supply the observed strides. Neither the concrete
key types nor the values are uniquely identified. In particular this comparison
does not establish either map's drop behavior.

## Replay

Run from the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e). The four crates.io archives
in census.json must be present in the local Cargo cache. All four are MIT OR
Apache-2.0. The script checks the archive hashes and extracts them unmodified
in temporary directories under work/. No Cargo graph, linking or execution
of the node is involved.

```sh
p=research/work-items/RE-001-node115-fx-rehash
mkdir -p work
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The primary build in each temporary directory uses

```sh
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --crate-type=rlib --crate-name rustc_hash rustc-hash-2.1.0/src/lib.rs -o librustc_hash.rlib
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --crate-type=rlib --extern rustc_hash=librustc_hash.rlib --emit=obj probe.rs -o probe.o
```

For regeneration use `python3 -B "$p/census.py" --write --register`, refresh
MANIFEST.sha256, stage the packet and run `make catalogue`. Registration uses
tools/register_census_delta.py and routes both rows to dep-rust-std.json.

## Comparison and limits

The two fresh builds agree on full STT_FUNC sections. bodies.bin concatenates
the unlinked compiler bytes in address order. census.json records hashes,
caller bytes, symbols, lengths and unwind records. No text masks, placements,
calls, RIP-relative references, vtables or text relocations occur inside
either callback. All jumps land on internal instruction boundaries. Both
CIEs and FDEs match outside the CIE backlink and initial PC fields of the
FDEs. Neither has an LSDA.

rustc-hash 2.1.1 changes exactly one byte per body, the rotate immediate
from 20 to 26 at offsets 334 and 327 respectively. This rejects that version
under the tested flags. All 788 single-bit changes, one-byte truncations and
one-byte shifts fail. The enclosing reserve functions and their allocation,
drop and panic paths are outside these two comparisons. Next compare those
two callers with the node allocator and value drop layouts.
