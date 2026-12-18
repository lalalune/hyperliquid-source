# RE-001 #3906 · token and vault record cleanup

Foundation allocation, rust-core dependency. Can a single set representation explain
both the inline walks and the different exceptional cleanup calls in two records?
Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 80ec0ff75d. Static comparison only. No gate requested.

## Reproduce

From the repository root on Linux with fresh work directories, rustc 1.95.0,
GNU binutils and pyelftools as recorded in offline.log, run

```sh
p=research/work-items/RE-001-record-cleanup-38f7260
bash "$p/build.sh" first
bash "$p/build.sh" second
rustc +1.95.0 -Vv
c++filt --version | head -1
python3 -c 'import elftools,sys; print(sys.version.split()[0], elftools.__version__)'
sha256sum src/node115-base/src/l1_map.rs research/work-items/RE-001-node115-l1map-sampler/jem.rs
python3 -B "$p/census.py" work/first work/second
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The build uses rustc directly, two codegen units, ThinLTO and the repository jem
allocator declarations. The linker is true. No executable or captured code runs.
The comparator reuses RE-001-map-evm-state-378eb40 and its ELF readers.
Pass --write to retain the generated census and object bodies. On a clean registry
without these windows, run `python3 -B "$p/register.py"` then `make catalogue`.

## Evidence

ELF VAs, complete half-open FDEs. census.json includes raw target bytes, caller
setup and call opcodes, CFI, LSDA, source offsets and operand destinations.
bodies.bin holds the unmodified post-ThinLTO function sections from state.rs.

| FDE | Caller evidence | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x38f7260..0x38f7423 | 0x38a0980 strides 0x158 at 0x38a09e0 and passes rsp+0x190 at 0x38a0b40 | 417/451 | 411/411 |
| 0x38f6670..0x38f67d6 | 0x38f2200 multiplies index by 0xb8 and adds 8 to the node base before 0x38f2241 | 330/358 | 326/326 |

The first body frees byte storage at +0x30, an eight-byte vector at +0x50
and optional byte storage at +0x68. The tree at +0x100 and the tagged tree
at +0x10 both call 0x39094e0. A high-bit sentinel at +0x80 guards 0x38f8500.
The second body frees two byte buffers at +0x20/+0x38. At +0x50 the small
case scales capacity by 72 and the tree calls 0x3913600. Tags below 2 at
offset zero skip the final tree walk. The other path calls 0x39094e0.

## Inference and controls

The registered TokenInfo visitor at 0x38a0980 (RE-002-node115-serde-family-b)
and VaultRelationship helper at 0x38f90a0 (RE-008-alt-spot-evm-outcome)
motivate the names. The probe uses a tree with 20-byte keys and unit values.
Option and the three-way relation have distinct cleanup helpers at 0x38ebfb0
and 0x38f90a0. Both reach the same tree walk. The annotation, time storage
and 48-byte member are layout models. Scalar meaning and original Rust types
remain unknown.

Both builds agree. Only four-byte PLT32 and GOTPCREL fields from object
relocations with addend -4 are masked for the two roots. Each destination
is separately checked, including the resume import. All five distinct direct
Rust helpers match outside their own relocations. Both walks also reference
the same navigate.rs path at 600:48 and 198:39 via PC32 and the same unwrap
GOT slot. Helper bodies receive no additional credit. The check rejects
a one-bit change at every byte including operands, shifted input and either
length error. The control changes time storage to eight bytes with a larger
annotation time, preserving the token stride but moving the tree and changing
bytes 89, 101 and 108. Reducing member storage to 40 bytes in that build
gives a 342-byte vault body instead of 358.

## Limits

Two relocation-qualified functions, zero raw-identical, zero unmatched in the
selected positive pair. Root CFI and LSDA checks do not cover helper unwind
records. No vtable dispatch is required by these bodies. Allocator, panic
and external unwind implementations, linked placement, complete data and
whole-ELF identity remain open. Next trace the member reader to distinguish
which parts of its 48 bytes are timestamps and which carry other values.
