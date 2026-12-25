# RE-009 #3923 · Spot user value in an owned MessagePack buffer

This packet reconstructs the single `abci` writer that the `user_states`
sequence calls at `0x417a6f4`. The complete Rust function agrees with
Linux x86-64 node #115 in **1,258 of 1,336 raw bytes** and **all 1,240
bytes outside recorded call relocations**. Its exception table, frame and
search row add 169 matching data bytes at the specified placement.

The immutable input is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The analysis and dependency base is
`3ec973d625a1aced38545d4d46000651ed099323`. All addresses below are
ELF virtual addresses, with exclusive ends. The sole measured code range
is `0x3bff1d0..0x3bff708` in `.text`, file offset `0x3bfe1d0`.
The input and rebuilt objects are parsed statically. Only independent Rust
tests run. No component gate change is requested.

## Target observations

At `0x3c13fa1`, the enclosing writer loads the eleven bytes `user_states`
from `0x7b9caf`. It passes the field at +0x3f0 to `0x417a2c0` at
`0x3c13fd2`. The call at `0x417a6f4` enters this function. The return
slot, record and serializer arrive in RDI, RSI and RDX respectively.
The serializer has its buffer capacity, pointer and length at offsets
0, 8 and 16. Byte +0x1b selects the map or array length helper
(`0x3d4f9a0` or `0x3d50540`). The first two fields each compare
against a temporary consisting of the four words 0, 8, 0, 0. The writer
counts nondefaults, then repeats both comparisons before writing.
The last test ORs the words at +0x40 and +0x48.

| Offset | Key store | Comparison | Value call | Evidence below the call |
| --- | --- | --- | --- | --- |
| 0 | `b` at `0x3bff31e` | `0x3d23830` | `0x4194940` | 32-byte rows, unsigned key and sparse `t h e` |
| 0x20 | `D` at `0x3bff459` | `0x3d22800` | `0x414df50` | 24-byte rows, formatted date and sparse `a c` |
| 0x40 | `S` at `0x3bff570` | either word nonzero | `0x3675580` | sparse `s r` |

Each named field writes `a1` and its one-byte key. The six reserve
sites call `0x43bd910`. Both collections emit pairs. On the first route
`0x41bfb40` calls `0x41cfc10` for the key and `0x3bfff90` for the
value. The key loads a word at `0x41cfcdf` and calls `0x3d51450`.
On the second route `0x41c29e0` calls `0x41cffb0` and `0x3674bc0`.
The key path continues at `0x41d0096` to `0x41b0be0`. Its indirect
call at `0x41b0c36` reads slot `0x64e1158`, a RELATIVE relocation to
`0x1628bc0`. That address has a [chrono NaiveDate Debug
comparison](../RE-002-node115-thinlto-constant-references/).
The formatted text is passed to `0x41c6610` at `0x41b0c55`.

Success stores the tag `0x8000000000000004`. The length error path
writes three words at `0x3bff28e`. The two collection errors and final
record error propagate 24 bytes through `0x3bff597` and `0x3bff5a7`.
[records.json](records.json) retains the complete original writer hex,
21 surrounding edges and the decoded destinations of all 24 call sites.

## Reconstruction and scope of the inference

[src/main.rs](src/main.rs) models the two collections as a ring or a
tree with a shared sequence iterator. The discriminator, split ring
pointer arithmetic, equality tests and drop sizes support these types.
The date formatter justifies using chrono 0.4.38 with Serde for the
daily key. The field and type names are inferred from the [reader
evidence](../RE-008-spot-user-states-115/), [balance
reader](../RE-008-spot-user-value-b-115/), [containing sequence
writer](../RE-002-node115-state-sequence-writers/) and [three inner
writers](../RE-001-node115-residual-user-volumes/). The probe has its
own locked dependencies, including Serde 1.0.229, rmp 0.8.14 and
rmp-serde 1.3.0. Its release entry keeps serializer instantiations
reachable by function pointers. The check compares the generated
`SpotUserState::serialize` symbol alone.

With three probe codegen units and checked release ThinLTO, the
[baseline](baseline.bin) already has 1,336 bytes and the same 24
RELA rows. It loads the second map through `[r15+0x20]` at +0x294.
The target loads `[r12]` after computing that pointer at `0x3bff210`.
The two differences at +0x296 and +0x297 disappear with the additional
LLVM passes `lower-constant-intrinsics,codegenprepare`.
[writer.bin](writer.bin) is the unlinked compiler output. The comparison
excludes only the four-byte operands from 20 PLT32 and four GOTPCREL
relocations, each with addend −4. Eighteen operand bytes also agree raw.
The destinations come from #115. The checker requires the expected
role and address at every site and consistent repeated symbols.

The object and target have equal CFA programs, CIE content after
resolving the personality, ranges, exception bytes and type lists.
Each comparison can unwind to a drop of the corresponding temporary.
The `b` landing pads at `0x3bff6ed` and `0x3bff6c3` call
`0x452caf0`, whose deallocation scales by 32. The `D` pads at
`0x3bff6d8` and `0x3bff6ae` call `0x45345b0`, which scales by 24.
The four secondary pads call through the panic-in-cleanup slot
`0x64df4c0`. The resumption path reaches the `_Unwind_Resume` PLT
entry at `0x63f0a50`. Both dynamic edges are verified.

[unwind.bin](unwind.bin) contains the 84-byte FDE at `0x12429bc`, the
77-byte decoded LSDA at `0x2f7468` and the eight-byte search row at
`0xc20904`. The FDE uses the compiler program and range with computed
relative pointers to CIE `0x103d604`, the function and the LSDA.
The search row uses the function and FDE offsets relative to the
header start. All three match without masking at that placement.
Three alignment bytes after the LSDA and the shared CIE receive no credit.

## Reproduction

Run from the repository root on Linux x86-64 with rustc 1.95.0
(`59807616e`, LLVM 22.1.2), Python 3.12 and Capstone 5.0.7.
Use two fresh output directories. [build.sh](build.sh) supplies all
compiler options, one build job, vendored dependencies and offline,
locked Cargo. [offline.log](offline.log) captures the run.

```sh
set -e
p=research/work-items/RE-009-i3923-abci-spot-user-writer
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/spot-proof-1
bash "$p/build.sh" work/spot-proof-2
python3 -O -B "$p/verify.py" --builds work/spot-proof-1 work/spot-proof-2
python3 -O -B tests/test_abci_i3923_spot_user_writer_115.py -v
```

For compiler-free replay use `python3 -B "$p/verify.py"`. For initial
recording, add `--write` to the command with two builds. That writes
only this packet's comparison files and its two dedicated shards.
The Rust tests cover all eight field-presence masks in both modes and
representations, wrapped storage, 15 to 16 rows, sparse inner values,
a leap day, integer boundaries, nine buffer capacities and failure at
every output prefix of one composite fixture. The fallible writer
exercises the generic Rust path. The registered specialization owns
a byte vector. Corruption checks reject a bit flip in each of 1,240
fixed bytes, 96 displacement bytes and 177 normalized unwind bytes.

## Remaining gaps

[helpers.bin](helpers.bin) preserves the ten direct non-PLT callee
candidates for inspection. Only the volume and reserve helpers in this
build agree outside their relocations. Seven have unequal extents.
The daily collector has 452 differing bytes outside its fields despite
the identical 831-byte extent. No helper is registered here. The
placement, transitive callees, original source names, business units,
complete checkpoint behavior and integrated ELF remain open.
Next compare how the two branches of the daily collector choose the
pair writer and initialize its temporary buffer.

## Superseded 1,336-byte comparison

The [earlier compiler probe](../RE-002-node115-vendored-p16-spot-user-state-vec/README.md)
was registered while the two new builds were being compared. Its
[original row](previous.json) is retained under `prior_candidate` using
the existing window ID. The replay verifies the old compiler output
against the same target and still finds the two differences at `+0x123`
and `+0x124`. These are distinct from this packet's negative control at
`+0x296` and `+0x297`. The old shard keeps the separate sibling record.
Replacing one row changes no interval or component denominator. The
[Linux replay](successor.log) checks the transition after registration.
