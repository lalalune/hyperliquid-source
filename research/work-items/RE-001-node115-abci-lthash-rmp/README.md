# RE-001 #3929 · ABCI LtHash at 0x36c5b50

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Registry snapshot
`28a7f408baf14389ebc63b3548407e0c7eb9a3e6`. The question is whether the
[ABCI entry](../RE-009-node115-abci-mapped-inventory/README.md) can be
reproduced together with its caller without duplicating an EVM window.

## Evidence

The [storage writer](../RE-009-node115-checkpoint-savep/README.md)
at 0x422f030 calls 0x38c20b0 at 0x422f172. Its MessagePack path writes
accounts_hash, contracts_hash and storage_hash when the map flag is set.
All three values call 0x36c5b50 at 0x38c2155, 0x38c219a and 0x38c21d9.
The inner record selects map or array length 3. It writes the u64
counters at +0x800 and +0x808 as n_elements and n_bytes, then the 2048
bytes at +0 as hash. The six key strings, lengths and all sixteen call
sites are checked against the two unlinked Rust symbols. The three
inner calls resolve to the same concrete Serialize instance in the
object and the same FDE in the node. Field roles follow the encoding.
Original Rust type names and the storage path selected at runtime are
unproven.

| ELF interval | Role | Raw equal | Fixed equal | PC32 / PLT32 |
|---|---|---:|---:|---:|
| 0x36c5b50..0x36c5ce5 | ABCI LtHash | 369/405 | 361/361 | 3 / 8 |
| 0x38c20b0..0x38c2224 | EVM caller control | 333/372 | 328/328 | 3 / 8 |

The 405-byte function replaces one uncompared ABCI entry. Keep the
parent with its existing EVM owner and the writer with storage. No
credit for helper bodies. [census.json](census.json) contains both
original bodies, symbol names, operand offsets and resolved targets,
CIE and FDE records, helper hashes and negative builds. [bodies.bin](bodies.bin)
contains only the two complete unlinked compiler bodies in table order.
Each relocation is four bytes with addend -4. Fixed FDE bytes agree
after excluding only the CIE pointer and initial PC. CIEs agree raw.
Neither method has an LSDA. The probe mutates one bit at every byte
position, including displacements, and tests both shorter and longer
targets. All are rejected.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (59807616e). The [source](lt.rs)
reuses the MIT checkpoint-savep Serialize implementations at the
snapshot above. It links the existing u64 field probe's locked fu,
serde, anyhow and tikv-jemallocator libraries. Only static files are
read. No captured or rebuilt executable runs.

```sh
d=research/work-items/RE-001-node115-abci-lthash-rmp
p=research/work-items/RE-009-node115-abci-rmp-u64-serialize-field/probe
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
python3 -B "$d/census.py" > work/lthash-rmp.log
diff -u "$d/offline.log" work/lthash-rmp.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[Replay](census.py) builds the locked dependencies offline once, then
builds the probe twice with edition 2021, opt-level 3, overflow checks,
ThinLTO, save-temps and eight codegen units. Both runs must produce
identical extracted code and records. A separate Direct wrapper passes
the monomorphized method through a typed function pointer. Removing
that use produces 402 bytes and loses the return pointer move at +0x159.
Sixteen codegen units with Direct produce 344 bytes. These are compiler
controls. They do not identify the target build flags.

## Remaining gaps

[Offline output](offline.log) retains five unequal helper extents.
The two length writers both produce 1031 versus 713 bytes, write_str
1133 versus 1270, write_uint 1966 versus 626 and serialize_bytes 1164
versus 332. Resolving a symbol to the expected address does not prove
that helper's implementation. Next compare out-of-line integer writers
and the shared 0x3d52310 call in each length writer. The JSON path,
dynamic execution, linked layout and whole-component identity remain
open. No progress or gate change.
