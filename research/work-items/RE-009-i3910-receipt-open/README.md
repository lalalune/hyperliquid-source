# RE-009 #3910 · EvmState default-family DB opens

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The question is which opens the receiving startup and reader actually request
and whether the entire Rust functions can be reproduced including operand
addresses. Both belong to Storage as **vendored-crates** dependencies.
The independent registration is [storage-receipt-open.json](../../byte-windows/storage-receipt-open.json).

## Results

| #115 FDE (end excluded) | rocksdb 0.21.0 Rust entry | ET_REL raw | Inspection ELF raw | Outside relocations | Placed |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x2a0db40..0x2a0e10d | `DB::open_for_read_only::<String>` | 1,328/1,485 | 1,327/1,485 | 1,325/1,325 | 1,485/1,485 |
| 0x2a0e110..0x2a0e680 | `DB::open::<&String>` | 1,239/1,392 | 1,238/1,392 | 1,236/1,236 | 1,392/1,392 |

The compiler object has 40 and 39 four-byte PC32, PLT32 or GOTPCREL
relocations. All 79 were placed before comparison, leaving zero masks.
Each FDE has an identical 63-byte instruction and padding region after
its address-bearing header and an identical 128-byte LSDA. Both zPLR CIEs
have the same encoding and resolve the indirect personality pointer to
`rust_eh_personality`. The target pointer is at 0x64efa28 and points to
0x5cad7b0. CIE displacements, FDE address words and the surrounding
exception sections are outside the text denominator.

## Observations and interpretation

[Disassembly](disassembly.txt) and [records](records.json) show two direct
write-mode call sites, 0x2ad9269 and 0x2cadefc. Each calls
`rocksdb_options_create`, sets `create_if_missing` to 1 and invokes
`rocksdb_options_prepare_for_bulk_load` on the same native pointer.
The flag setter tests SIL and writes byte zero. The latter wrapper jumps
from 0x5d34c74 to 0x60b2170. Both RIP-relative constants in the registered
bulk-load body agree with the C++ settings for two levels, the L0 trigger,
six write buffers and one buffer to merge. See the
[existing receipt test](../RE-009-node115-i3910-a/README.md) for the
other stored options. The two callers pass references to the formatted
paths at state offsets 0x630 and 0x3c8 and to 40-byte options at offsets
0x608 and 0x3a0.

The read-only caller 0x2ae290f creates default options, moves a complete
24-byte String into the argument slot at rsp+0x50 and sets ECX to 1.
All three paths use selector 2, the formatter at 0x1696db0 and the slash
template at 0x43aa84. The selector reaches the eight bytes `EvmState`
at 0x459a58. This binds the reader and the two receivers to the same
path kind. The scan accounts for all direct E8/E9 candidates and checks
for relative data pointers. Indirect execution coverage is unknown.

The Rust entries set the descriptor Vec to capacity zero, pointer 8,
length zero, and both iterator endpoints to 8. The `Options` native
pointer at +0x20 reaches `open_raw` at 0x2a0e800. The signed table at
0x6012ec dispatches on the access byte. The write path passes tag zero
from 0x6026d8, selecting `rocksdb_open` at 0x5d33cb0. The reader stores
tag one and the incoming CL at rsp+0xf0 and +0xf1. Its arm at 0x2a0e954
passes the bool in EDX to `rocksdb_open_for_read_only` at 0x5d33f20,
so an existing WAL is an error. The two other table entries resolve to
the secondary and TTL opens. The empty descriptor path opens RocksDB's
default column family without specifying a column-family array. The Rust
map conversion at 0x5c409d0 concerns an initially empty handle map.

The resulting `Vec<OptionsMustOutliveDB>` collector is the 657-byte
0x235ccf0 specialization reached at 0x2a0dc13 and 0x2a0e1de. This supplies
element-type evidence for the previously ambiguous registered
`RE-001-node115-bytes-1111-b` collector. Both sites construct an iterator
over exactly one cloned options lifetime record followed by no descriptor
records. The matched probes retain the concrete type in their relocation
symbols. The drop glue at 0x29f2fb0 is also consistent with this vector
at these sites despite its generic layout match to a JSON vector in older
evidence. This packet changes no helper registrations.

Relevant licensed sources under `src/node115-db/vendor/` are
`rocksdb-0.21.0/src/db.rs` (open, open_cf, open_cf_descriptors_internal,
open_raw), `librocksdb-sys-0.11.0+8.1.1/rocksdb/db/c.cc` (plain and
read-only C APIs and options) and `rocksdb/options/options.cc` in that
same sys crate (PrepareForBulkLoad). The exact cached Rust crate used in
the build has the same db.rs SHA-256 as the checked-in vendor file.

## Independent placement and limits

[Compiler records](compiler.json) preserve the object and linked bytes,
original symbols and addends, literal section order, helper candidates,
displacements and unwind metadata. [verify_open.py](verify_open.py) erases
**both** complete candidates in memory before deriving bindings. Its
placement function receives only compiler inputs and disjoint bindings.
Every field is computed as symbol address plus object addend minus field
address. [placed.hex](placed.hex) is the concatenation of these outputs
in ascending VA order. Only after prediction are the original bodies
restored for comparison.

* Single non-generic foundation witnesses, their FDEs and hashes, and
  unique relative GOT slots bind the library calls. memcpy uses GLOB_DAT
  and unwind resume uses the PLT and dynamic symbol.
* The directory diagnostic is unique. The null-handle string occurs three
  times, only one followed by the compiler's next aligned 24-byte
  ReadWrite value. The second load of the message has addend +10, thus
  addresses its trailing 16 bytes.
* Whole-FDE comparisons find unique specializations for both path
  conversions, the raw switch and the handle-map conversion. The two
  vector cleanups and the map cleanup each have only one matching
  candidate with no remaining direct callers or relative data references
  after simultaneous erasure. Their shared edges bind the options drop
  and the map iterator. The nearest two independent io::Error destructor
  calls on either side agree on one clone. These are testable layout and
  call-graph inferences specific to this image.
* The collector is identified by the shared options destructor, unwind
  vector cleanup, three atomic retains and reserve arguments (alignment 8,
  size 32). This probe's collector uses 435 bytes and its 938-byte map
  iterator differs in block order. Neither callee body is claimed here.
  The two target opens share those destinations. The raw switch is
  separately compared for all 440 non-relocation bytes and all four
  access arms, with no additional coverage credited.

## Reproduction

Run from the repository root with Linux x86-64 Rust 1.95.0, libclang,
binutils and the locked Cargo dependencies cached. Two independent clean
offline builds on Boat 07 gave identical compiler records. The preserved
[log](offline.log) includes the tool versions, object hashes and checks.

```sh
p=research/work-items/RE-009-i3910-receipt-open
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify_open.py"
workdir=$(mktemp -d work/receipt-open.XXXXXX)
bash "$p/build.sh" "$workdir"
python3 -B "$p/verify_open.py" --build "$workdir"
```

The two measured monomorphizations are from unmodified rocksdb 0.21.0
with default features off. A third, unmeasured path specialization takes
the address of the standard I/O error destructor in the same codegen unit.
This keeps the destructor ABI by reference. Without it, LLVM promotes
the argument and changes two LEAs into loads in the write opener. The
probe uses ThinLTO, 16 codegen units and checked overflow. These are
reproduction parameters. The native archives are intentionally empty,
and the inspection link permits unresolved references. Neither this link
nor the captured node is run. No assertion is made about runtime outcomes,
full native linkage, other database modes or whole-node equivalence.

Checks reject one bit flip per placed field, opcode edits, one-byte shifts
in both directions, truncation, swapped path specializations and CFI/LSDA
mutations. Field flips still pass the masked comparison, which is why
the zero-mask comparison is checked separately. No completion gate changes.

The local `storage-receipt-open.json` records the comparison at the time of the probe.
The shared registry already has these extents. The integration updates those
entries in place and retains the previous compiler comparison. The local
file is excluded from the registry to prevent duplicate credit.
