# RE-012 #3911 | Node #115 native IP admission pool

The Rust constructor for `Pool::new` reproduces the entire
`0x47710e0..0x477165a` FDE when its 40 linker fields are resolved from
other functions, ELF relocations and data. The comparison target is
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The transport source revision for both clean Linux builds was
`7f21f18d2f99514a8d8d5c84635931ecb883bada`.
[Input hashes](source-inputs.sha256) pin the selected Rust files,
comparison recipes and both earlier candidates at that revision.

| Candidate | Raw equal | Equal outside 40 four-byte fields |
| --- | ---: | ---: |
| [Archived e122cba201 section](../RE-012-node115-ip-semaphore-constructor-validation/e122cba201-rebuilt.hex) | 1,196/1,402 | 1,194/1,242 |
| [Base registry section](../RE-012-node115-ip-semaphore-constructor/rebuilt.hex) and [fresh Rust builds](offline.log) | 1,244/1,402 | 1,242/1,242 |
| [After independent placement](placed.hex) | 1,402/1,402 | 1,242/1,242 |

The improvement over the base registry is **158 raw bytes** in one
existing 1,402-byte window. All 1,242 bytes outside the linker fields
already matched. The final comparison uses no mask.
The [archived result](../RE-012-node115-ip-semaphore-constructor-validation/README.md)
has 48 differing bytes in 24 stack displacements. Both the base and the
[live pool source](../../../src/net-utils/src/ip_semaphore.rs) already
account for those differences. The replay checks all 48 historical offsets.
The unplaced candidate stays in `prior_candidate` for the same window.

## Boundaries and calls

The authenticated `.eh_frame` entry covers ELF virtual addresses
`[0x47710e0, 0x477165a)`, file offsets `[0x47700e0, 0x477065a)`.
Three decoded indirect calls at `0x2afa224`, `0x5a5e3a2` and `0x5a5e3c6`
use the same slot `0x64e7520`. Its RELATIVE addend is the FDE start.
[Caller records](placement.json) retain the instructions and containing
FDEs. These are three checked references, with no claim of a complete
caller census. The [source and layout analysis](../RE-012-node115-ip-semaphore-constructor/README.md)
describes the result pointer, capacities, name and ownership transfers.

## How the addresses were resolved

[objects.py](objects.py) reads the compiler's RELA records and symbol
definitions. [inputs.json](inputs.json) retains the offsets, kinds,
addends, section hashes and referenced data. For the vendored Tokio path
only, the compiler's registry prefix and length vary. The extracted record
keeps the crate suffix and source coordinates. This does not change any
constructor instruction.

[place.py](place.py) authenticates the ELF and blanks **the entire constructor**
before deriving any field. Its read helper also refuses ranges crossing
that function. The code uses the FDE boundaries and original compiler
sections. It never takes linker values from the saved constructor
comparison. [placement.json](placement.json) gives the address and
independent basis of every signed 32-bit field.

- The vacant semaphore branch in `0x476fb90` supplies the permit maximum,
  its formatter and the source location of Tokio's capacity guard. The
  same path identifies allocation, allocation error, unwind and cleanup
  calls. Both imports resolve through the ELF dynamic symbol records.
- `0x4770930` and `0x4771660` distinguish the two display implementations,
  the sampling constant, observer entry and observer cleanup. Several
  display functions have identical non-relocation bytes. Their callers
  disambiguate the instances. The lock create and drop slots both come
  from the disjoint function at `0x5649680`.
- The line 28, column 35 location is the unique relocated record for
  `net_utils/src/ip_semaphore.rs` with that size and those coordinates.
  The two vector loads in `0x47718a0` select the two halves of the empty
  map. The second load has addend 12, so the constructor addresses the
  same symbol 16 bytes farther on than its first load.
- The 48-byte closure table contains two pointers to the adjacent
  computation and a shim that calls it. The loader's RELATIVE records
  identify the remaining methods. The mutex and registry cleanup
  routines each have one matching FDE after excluding the constructor
  and comparing their compiler bytes outside their own relocation fields.

The object contributes 24 GOTPCREL, 12 PC32 and four PLT32 fields.
The address arithmetic uses the symbol or slot address plus the object
addend minus the virtual address of the field. Two of the original 160
zero bytes inside these fields were already correct. Only after placement does
the verifier read the held-out bytes for comparison. The raw SHA-256 is
`42a37dbf8d9b6a146327b41470416cde070ebc827dfadb5eab9e9f24132ab677`.

## Rebuild and controls

The previous admission harness re-exported a timing type that moved.
[rebuild.py](rebuild.py) uses the actual admission Cargo manifest, the
[resolved lock](admission.lock), the pool driver and the current
`src/net-utils` module. The [pool driver](../RE-012-node115-pool-constructor/build.py)
compiles the observer separately as a PIC library with 16 codegen units.
It compiles the pool with 15 units, PIE, optimization level 3, overflow
checks, ThinLTO and the path remapped to `net_utils/src`. Two clean Rust 1.95.0
ThinLTO builds on Linux x86-64 reproduced the object, all relocation inputs, the 84-byte LSDA and
its 12 call-site entries. Reversing the observer binding again left 34
differences outside relocation fields. The [earlier integrated worker](../RE-012-node115-pool-constructor/records.json)
also retains its 1,398-byte unequal extent. That variant was not rebuilt here.
[offline.log](offline.log) retains both builds. The [placement checks](placement.log) reject seven
changed linker inputs and a read across the withheld boundary. Each of
1,402 one-bit mutations, one per byte, is located at the correct offset.

From the checkout root with the pinned Rust toolchain and cached
dependencies, run the commands below. The static replay used Python
3.12.14 and Capstone 5.0.7 on macOS arm64. The two Rust builds and
library tests used Linux x86-64, rustc 1.95.0 and LLVM 22.1.2.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-pool-live-rebuild
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
sha256sum --quiet -c "$p/source-inputs.sha256"
python3 -B "$p/place.py" | diff -u "$p/placement.log" -
mkdir -p work
CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true python3 -B "$p/rebuild.py" | tee work/pool-rebuild.log | diff -u "$p/offline.log" -
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/net-utils/Cargo.toml --target-dir work/pool-t --all-features --lib | tee work/pool-tests.log
```

The replay requires cached dependencies from [admission.lock](admission.lock).
It builds two fresh temporary trees. Neither emitted driver runs. The
compiler record and comparison output must agree across builds. Test
order and elapsed time may vary.

## Evidence and limits

- Change types include non-UI reconstruction and exact byte comparison.
- Proof of change includes [link fields](placement.json), [compiler inputs](inputs.json)
  and [predicted bytes](placed.hex).
- Test results include [182 passing transport library tests](tests.log).
  The log keeps the individual test outcomes and suite result.
- Runtime logs cover [offline builds](offline.log) and [static placement](placement.log).
  The captured executable was never run.

Three helpers differ in size in both builds.

| Helper | ELF VA | #115 bytes | Rust bytes |
| --- | --- | ---: | ---: |
| Lock constructor | `0x154c700` | 1,547 | 564 |
| Lock drop | `0x15516f0` | 1,790 | 725 |
| Observer constructor | `0x1548bb0` | 909 | 446 |

The placement proves the indirect slots selected by separate
callers. Those three bodies remain unmatched. The 15 supporting functions
are checked outside their own relocation fields. No supporting function
or module gate receives new credit here. The Rust pool and table names
are inferences. This result depends on the target's link layout and does
not reconstruct the linker, complete transport, or reproduce the ELF.

The next question is whether the full observer configuration path at
`0x1548bb0` explains the 909-byte target extent. No full transport or
whole-node acceptance gate is requested.
