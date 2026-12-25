# RE-006 #3915 · Pointer tables used by orderbook readers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and build base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Inventory and collision recheck at `9728374280b7051d25c9b045f9c806268a5b8a74`.
All addresses are ELF virtual addresses. Only the new Rust tests were run.
The capture was read statically. No acceptance gate change.

## Result

Of the 210 pointer-table addresses in the refreshed [inventory](../RE-006-i3915-orderbook-data-inventory/README.md),
156 already fall in data windows when both inline entries and indexed shards are counted.
The remaining **54 addresses identify 51 objects**. Three addresses point 16 bytes
inside a 32-byte initializer. The Rust objects match all 2,136 file bytes. Their
131 pointer slots resolve to 111 distinct read-only extents (865 bytes) and
three independently placed thread-local callbacks.

[ob-pointers.json](../../data-windows/ob-pointers.json) adds 48 disjoint data
windows (2,112 bytes), bringing address coverage to **207/210** on that inventory.
Of these bytes 1,024 are zero-filled relocation fields and 1,088 are other data.
[records.json](records.json) preserves the raw comparison, the source sections,
referent contents, the addends from the target and a disassembled use per object.
The three 8-byte callback cells are evidence only. Each consists entirely of a
relocation, which `byte_progress.compare_data` rejects. Their neighbors belong
to other registered objects.

| Object | Count | Bytes | Dynamic slots | Registered |
| --- | ---: | ---: | ---: | ---: |
| Derived field and variant name arrays | 28 | 1,728 | 108 | 28 |
| Sequence length diagnostics | 11 | 176 | 11 | 11 |
| Numeric field bounds | 5 | 80 | 5 | 5 |
| Empty hash table initializers | 4 | 128 | 4 | 4 |
| RandomState LocalKey cells | 3 | 24 | 3 | 0 |

The starting inventory contained 206 pointer addresses with 156 already
covered. Four more uses entered the refreshed list at 0x6421df8, 0x6421e58,
0x6422118 and 0x647d3d0. [offline.log](offline.log) includes both counts and
a check for overlaps across the entire proposed intervals. This comparison
uses the actual data registry, including entries omitted by a shard-only scan.

## Evidence

### Serde

[common.rs](common.rs) asks the existing `Deserialize` implementations
for their fields and variants. It also feeds the actual derived visitors an
empty sequence. [state/lib.rs](state/lib.rs) uses the reconstructed
[family A state types](../RE-008-fam-a-order-decoders/state/l/src/book.rs).
[wire/lib.rs](wire/lib.rs) uses the [action payloads](../../../src/node115-alt-trading-action-deserialize/src/payloads.rs)
and [wire types](../../../src/node115-alt-trading-action-deserialize/src/types.rs).
It tests numeric keys 0, the last legal index, the first outside index and
`u64::MAX` with two field counts. Each crate keeps its own lock because the
two existing projects use distinct path packages with the same `alt_u256` identity.

[source.py](source.py) starts at named Rust functions, follows object-file
PC32 references and local sequence visitor calls, and extracts entire sections.
The release objects are built without test code. No target data, exported
identifier list or target address is a build input. Every string slot has a
compiler R_X86_64_64 relocation into read-only text. The checker compares the
entire pointed-to string using the compiler's length, including the order of
all aliases. The target has R_X86_64_RELATIVE at each such offset. No difference
is masked. Target placement of merged strings is observed from .rela.dyn.
This does not predict the full linker layout.

[compare.py](compare.py) checks one complete FDE's disassembly per selected
object. At 0x25d032c the visitor passes a pointer to 0x6432998 in RCX,
sets R8D to 22 and calls 0x17fbba0, which loads the unknown-variant format.
At 0x2877136 the pointer to 0x643edf8 goes in RDX and ECX carries 2 into
0x2cf1270, which loads the unknown-field format. All 28 array witnesses check
the register pair and count against the compiled section and distinguish
the helper by its format reference. For example, both 0x288a770 and
0x50ba2e0 have registry labels suggesting struct visitors. The error calls
at 0x288a7e7 and 0x50ba342 actually select variant diagnostics.

The 16 length and field-bound objects each occur beside an Expected vtable
whose observed words are 0, 16, 8 and a relative relocation to 0x5c4f180.
The observed `PerpData` path at 0x18e190b loads 0x641f1d0 and sets ESI to 3
before calling 0x17fbb40. The second site at 0x18e1d16 supplies 4. A preliminary
[family B](../RE-002-node115-serde-family-b/harness/l/src/book.rs) probe
yielded 0 on an empty sequence even though its diagnostic string matched.
Family A defaults the first three fields and yields 3. The earlier test
only checked the suffix and its output is retained in the log. The final
state test checks the complete diagnostic. The Level path at 0x1eb9782
supplies 5. For OrderCore a jump from 0x1eb4224 carries 7 to 0x1eb425a,
while fallthrough after 0x1eb4255 carries 8. The empty Rust sequences give
5 and 7 respectively. These are bounded static call-site checks, with no
claim about execution of the full decoder.

### Empty maps and thread-local callbacks

[multi.rs](multi.rs) constructs empty standard hash maps in two modules.
Two codegen units and low inlining thresholds retain the callback cell.
In the first unit the constructor references an 8-byte LocalKey cell,
calls LocalKey::with and loads a 32-byte initializer at offsets 0 and 16.
Each initializer has one relocation to a 16-byte control group of 0xff at
0x450150. Three reader copies take the two half addresses separately.
The JSON reader instead loads from 0x6422a30 and 0x6422a40 at 0x1e94e03
and 0x1e94e0f. The key/value types used for the empty probes are
representative. These constants do not identify particular generic types.

| UserData FDE | Cell | LocalKey::with | FnOnce | get_or_init_slow | Empty initializer |
| --- | --- | --- | --- | --- | --- |
| 0x1bc2bc0 | 0x641ce88 | 0x29af3c0 | 0x1879450 | 0x26a0430 | 0x641f960 |
| 0x316eb30 | 0x64624c8 | 0x3f13310 | 0x3000c80 | 0x3f11000 | 0x6464f10 |
| 0x49cc590 | 0x64978f0 | 0x4f0a070 | 0x484e0a0 | 0x4e39080 | 0x649a358 |

Of the three complete 60-byte FnOnce FDEs, 135/180 bytes match before
placement and 180/180 after both GOTTPOFF relaxations and the PLT32
call. The signed TLS displacement of -1104 and the unplaced body are
cross-checked with the [clap TLS packet](../RE-002-node115-clap-randomstate-tls-link/README.md).
That packet itself used 0x1879450 as one displacement witness, so the
placement evidence is shared. The other codegen unit's 48-byte FnOnce
is excluded. All three 45-byte LocalKey::with bodies match after PC32
and GOTPCREL placement. The [sysroot peer placements](../RE-002-i3929-sysroot-peer-relocations/README.md)
match all three slow helpers, which call 0x5c9fdb0. These previously
registered code windows earn no additional code credit here.

## Ownership and limitations

[users.tsv](users.tsv) records all 383 FDE/address pairs found by the
inventory's LEA/GOT scan across 229 functions. Registry owners are a snapshot
of the source base. Other direct loads, transitive uses and code outside
FDEs are outside that scan. The four new witnesses were open on the base.
All 51 selected users appear as reviewed orderbook FDEs in the refreshed
ownership inventory. Many objects have other users. Assignments in
[cases.py](cases.py) are research allocations inferred from the reconstructed
types, users and [type owner review](../RE-001-node115-function-owners/type-owners.tsv).

* Orderbook receives 13 windows (880 B), covering the seven sequence
  types and OrderDescription. PerpData follows the book model and the
  refreshed reader allocation despite a split in the older type review.
* Action wire receives 25 windows (992 B) for order payloads and nested
  wire enums. The two cancel models genuinely produce the same array.
  Risk receives one (32 B) for ReferenceOracleKey, a split type with
  three additional L1Map consumers naming that key. These names are inferences.
* The five generic bound messages (80 B) and four empty initializers
  (128 B) are marked as dependencies under orderbook.

No read-only referent, Location, vtable or text window is added here.
The malformed controls include 13 substitutions with different genuine
probes whose unrelocated bytes are identical. Checking the referents rejects
all 13. Further checks cover every single-byte change in the compared data
and referents per use, short and long bodies, alias swaps, count changes,
missing or altered relocations, wrong TLS offsets and other slow callbacks.
See the counters and the excluded cells in [records.json](records.json).

## Checkout reproducibility

The first replay compared complete compiler metadata literally. A second source
directory reproduced the data and all target checks but changed the two Cargo
object hashes and compiler-assigned identifiers. That caused the final
records.json comparison to fail. [checkout.log](checkout.log) records the
failure, independent builds and controls. The original object hashes and names
remain in records.json.

For each build, replay follows its own symbols and relocations, recomputes all
51 target records and compares them to the pinned records. Only the Cargo
units state.o and wire.o may differ in whole-object hashes and compiler
identifiers. For those units, identifier comparison assigns an ordinal per
distinct 32-hex Lanon stem or terminal 16-hex Rust function hash per object.
It preserves the symbol stem, anonymous section number and alias relationships.
The object hash must change exactly when its set of compiler identifiers
changes. This rule applies only to evidence metadata. All code and data in
scope, offsets, relocation kinds, addends and referent strings are still
compared. Both standalone map object hashes remain exact.

## Reproduce

From the repository root on Linux x86-64 with Rust/Cargo 1.95.0, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.32. Both clean builds reproduced
all four object hashes and passed four tests each. [build.sh](build.sh)
sets the flags, pins the toolchain and runs only offline Cargo commands.
The log includes upstream warnings and the isolated 48-window catalogue check.

```bash
set -eu
P=research/work-items/RE-006-i3915-pointers
W=$(mktemp -d work/ob-pointers.XXXXXX)
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/compare.py"
bash "$P/build.sh" "$W/a"
bash "$P/build.sh" "$W/b"
for n in state wire maps0 maps1; do cmp "$W/a/$n.o" "$W/b/$n.o"; done
python3 -B "$P/compare.py" --objects "$W/a" "$W/b"
python3 -B "$P/users.py" > "$W/users.tsv"
diff -u <(cut -f1,2 "$P/users.tsv") <(cut -f1,2 "$W/users.tsv")
```

To repeat the path check, run the two builds in separate checkouts, then
pass the absolute paths of both output directories to `compare.py --objects`.
For this check omit the whole-object `cmp` loop, which checks same-directory
determinism. The optional `--write` requires two byte-stable compiler records
and regenerates the local records, probe bytes and shard. Later code registrations can change the
last three columns of the user table. Current inventory counts are
printed during replay. Next check direct loads from reader FDEs that
were absent from the LEA/GOT inventory and distinguish any additional
interior references before counting objects.
