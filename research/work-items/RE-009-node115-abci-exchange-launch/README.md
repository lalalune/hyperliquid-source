# RE-009 #3923 · Exchange root launchers

Component `abci`. The target is Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`. This
non-UI comparison uses static ELF reads and local Rust builds in an
offline Linux Boat workspace. No captured executable ran.

## Which operands reach the root jobs?

The call at `0x269a7f4` reaches `0x2b7f5b0`. The calls at
`0x4e34964` and `0x4e35324` both reach `0x54423c0`. All three put
the address of a 74-pointer block in `rdi` and the root address in `rsi`.
The first input receives the block base. The next 58 take pointer
indices 16 through 73. Each pair stores a data pointer and a descriptor.
The two launchers place the pairs at `rsp+0x8` and `rsp+0x10`
respectively. Each allocates `0xb68` bytes of stack space.

Both functions test the signed minimum root tag and return 1 on a leaf.
The count guards at `0x2b7fc1a` and `0x5442a2d` return 3 unless the
child count is 59. The success path groups the pairs into 59 singleton
slices and zips them by value with the mutable 24-byte slots. The
[slot mapping](../RE-009-node115-checkpoint-to-root-slots/README.md)
supplies the field labels in [launch.rs](launch.rs). The names and
storage types are inferred. Array widths, alignment, destructor
presence, descriptor identities and argument order are checked against
the target. The lead group represents 16 pointers.

Each launcher references 45 distinct 40-byte descriptors. Each set has
28 non-null drop routines, 44 visit destinations and 36 child constructors.
The two tables for ordinals 17 and 24 have the same layout and targets.
Ordinal 55 uses the table for 24. Slots 8, 10 and 58 visit `0x44e7090`,
`0x3d26c30` and `0x3d25f00` respectively. The
[lower](../RE-009-i3910-a-root-dispatch/README.md) and
[upper](../RE-009-i3910-b-root-dispatch/README.md) dispatch packets
established these input roles. The new build checks all 118 method
positions per launcher in the Rust object, its linked executable and
the target's dynamic relocations. Type tags distinguish equal-width
fields. Probe callbacks retain the receiver address, ordinal type and
slot visit count. They model the call boundary only. Concrete nested
methods, boxed writer payloads and destructor implementations remain
outside this comparison.

## Whole-body comparison

Each address below is an ELF VA with an exclusive end. Both bodies
have an indexed target FDE, a complete Rust object section containing
one STT_FUNC, a linked STT_FUNC and equal unwind programs. There is no
LSDA or personality on either function. Each length occurs once among
the target FDEs. Two fresh builds per configuration reproduced the same
object bodies, relocations, table bindings and comparisons.

| Function range | FDE | Bytes | Equal raw | Equal outside fields | RELA fields |
|---|---|---:|---:|---:|---:|
| `0x2b7f5b0..0x2b807ec` | `0xd7f430` | 4,668 | 4,476 | 4,476 / 4,476 | 48 |
| `0x54423c0..0x54435c4` | `0xf7f2ac` | 4,612 | 4,430 | 4,428 / 4,428 | 46 |
| Combined | | 9,280 | 8,906 | 8,904 / 8,904 | 94 |

[bodies.bin](bodies.bin) contains the two unmodified ET_REL code sections
in table order. [records.json](records.json) keeps raw differences,
masks, hashes, target methods, compiler symbols and unwind evidence.
The [shard](../../byte-windows/abci-exchange-launch.json) selects only
the two launchers. Each mask is an emitted four-byte RELA operand with
addend `-4`. The 90 PC32 fields select tables. Three PLT32 and one
GOTPCREL select calls. Resolving the operands at their observed
destinations on a temporary copy reproduces every target byte. This
placement checks bindings and adds no raw-byte credit. The compiler
never receives target bytes.

### Callees and open comparisons

At `0x2b8076c` the lower body calls the worker accessor at `0x5bbd780`.
The fallback at `0x2b80781` uses GOT slot `0x64e4e70` to reach
`0x5bbc210`. The final call at `0x2b807df` selects the Rayon bridge
helper at `0x29f9300`. Its 1,248-byte target body differs in length
from this build's 715-byte helper.

The upper body calls the Rayon zip CallbackB at `0x54435b7`. The linked
callback matches `0x57c3b30` on 125 of 125 bytes outside three fields
and has equal unwind information. It calls the same worker accessor
and registry. The accessor and registry agree outside their own
relocation fields. The worker TLS displacement differs. The next
715-byte bridge at `0x5b37320` has 130 unequal non-relocation bytes in
this build, including different register assignments and store order.
The earlier dispatch packet measured a different compilation context
for that bridge. This result preserves the mismatch. No callee or
data window is claimed here.

## Reproduce

Run from the repository root. The [offline log](offline.log) gives
the exact versions and outcomes. The default replay needs Python
3.12 and Capstone 5.0.7. A rebuild also needs the Linux x86-64 Rust
1.95.0 toolchain, GCC 13 and pyelftools 0.33. Cargo reuses the
[vendored manifest](../RE-009-i3910-b-root-dispatch/Cargo.toml) and
[lockfile](../RE-009-i3910-b-root-dispatch/Cargo.lock) for Rayon 1.10.0,
rayon-core 1.12.1 and tikv-jemallocator 0.6.0. It builds offline with
one job. The native probe uses edition 2021, checked overflow, `-O`,
16 codegen units, ThinLTO and linker `--emit-relocs`. A separate Rust
module for the parallel group and LLVM import limits of 1250 and 185
reproduce the two inlining boundaries. The limits describe the
experiment. Original compiler flags and source identity are unknown.

```sh
p=research/work-items/RE-009-node115-abci-exchange-launch
export CARGO_HOME="$PWD/work/empty" CC=gcc-13
mkdir -p "$CARGO_HOME"
rustfmt +1.95.0 --edition 2021 --check "$p/launch.rs"
python3 -B "$p/check_launch.py" --rebuild
python3 -B "$p/check_launch.py"
python3 -B -m unittest discover -s tests -p test_abci_exchange_launch_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[compiler.py](compiler.py) performs both fresh builds in temporary
directories, checks the linked call and descriptor targets and runs
the Rust test at optimization levels 0 and 3. A three-worker run
checks reuse and receiver order. Single-worker runs inject each
failure position and retry. Leaf and wrong-length cases are also
covered. Corruption checks exercise every byte position, all
destinations, a short FDE, exchanged table identities and actual Rust
builds with swapped equal-typed projection arguments. When comparing
records from different paths the verifier allows renumbering compiler
hash suffixes while preserving name equality classes. No instruction
bytes are altered by that comparison.

The evidence is limited to these launchers. It requests no milestone
or whole-ELF gate. The next question is which Rayon call context
reproduces the 1,248-byte lower helper and its serial-worker call.
