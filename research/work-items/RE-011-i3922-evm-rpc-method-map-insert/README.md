# RE-011 #3922 · jsonrpsee method map: FxHashMap<&str, MethodCallback>::insert 0x2a32130, its reserve_rehash and the MethodCallback drop (library code)

Component evm-rpc (research allocation). Dependency: `rust-std` (std `HashMap` and its hashbrown) instantiated for a jsonrpsee-core 0.26.1 type. Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. These are
library generics instantiated for a jsonrpsee type, not first-party evm-rpc code.

## Question

0x2a32130 (1002 B) was a C row of the [evm-rpc function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md):
its only caller is the evm-rpc router 0x2e375a0. It hashes a `&str` with the rustc-hash FxHasher (see the
[fxhash packet](../RE-011-i3922-evm-rpc-fxhash-str/README.md)), probes a SwissTable with 40-byte buckets,
compares keys with `bcmp` and returns a 24-byte value whose None is tag 4. What is it?

## Result

Observation ([verify.py](verify.py), [records.json](records.json), [offline.log](offline.log)): the build in
[src/main.rs](src/main.rs) gives three functions that are equal to #115 outside their relocation fields, and
every relocation resolves (15 equal, 6 open imports: `bcmp`, `_Unwind_Resume`, `_rjem_malloc`, `memset`,
`memmove`, `_rjem_sdallocx`):

| Address | Bytes | Function | Dependency |
| --- | ---: | --- | --- |
| 0x29f10f0..0x29f1144 | 84 | `drop_in_place::<jsonrpsee_core::server::rpc_module::MethodCallback>` | already registered (node115-i3929-hse2-29f10f0), not claimed |
| 0x2a32130..0x2a3251a | 1002 | `HashMap::<&str, MethodCallback, FxBuildHasher>::insert` | rust-std |
| 0x2f19f00..0x2f1a8c4 | 2500 | `RawTable::<(&str, MethodCallback)>::reserve_rehash` (FxBuildHasher `make_hasher`) | rust-std |

Two new windows, 3,502 bytes (0x2a32130 and 0x2f19f00), in [evm-rpc-method-map.json](../../byte-windows/evm-rpc-method-map.json).
Those two extents were not registered before; 0x29f10f0 was, so it is verified here but not claimed. The bucket is 40 bytes because the key is a `&'static str` and
`MethodCallback` is a tag plus an `Arc<dyn Fn>`; the four Arc arms are the four `drop_slow` tail calls of
0x29f10f0. Data references: the 16-byte SSE constants 0x450790 (in 0x2a32130) and 0x454f80 (twice in 0x2f19f00), the
MethodCallback jump table 0x600ff4 (in 0x29f10f0) and two objects used by its capacity-overflow panic (0x49bd80, 0x641cc98) are equal. The
controls (panic line, source path, call moved by eight bytes, one code byte, two data references swapped)
each lose a function.

Inference (not proven here): jsonrpsee keeps its methods in `Methods`, an `FxHashMap<&'static str,
MethodCallback>`, and the router 0x2e375a0 inserts into it while building the RPC module.

## Extractor change

The extractor of the earlier packets assumed every rip-relative field is the last four bytes of its
instruction. 0x2a32130 has `shufpd xmm1, [rip+X], 0x2`, where an imm8 follows the field (addend -5), so the
old extractor looked one byte before the constant, judged it wrong and dropped the function (negative result
in [offline.log](offline.log): no 1002-byte code node). [extract.py](extract.py) here decodes each code body
with capstone, takes the real distance from a `pc32` field to the end of its instruction, and stores the
inner offset so that the unchanged [link.py](link.py) rule (field + 4) lands on the referenced byte. GOT
fields keep the four-byte rule. For instructions without a trailing immediate nothing changes.

## Harness

[src/main.rs](src/main.rs) takes `FxHashMap::<&'static str, MethodCallback>::insert` as a function pointer
behind `black_box`. Same crates and profile as the [register-error packet](../RE-011-i3922-evm-rpc-register-error-debug/README.md)
(jsonrpsee 0.26.1 server+macros, tikv-jemallocator 0.6.0, thin LTO, 16 codegen units, the harness crate at 1
codegen unit, rustc 1.95.0, v0 mangling), plus rustc-hash pinned to 2.1.0 (#115 uses 2.0.0 or 2.1.0, see the
fxhash packet). The program is only compiled, never run.

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0, python3-capstone and the crates in the lock:

```
d=research/work-items/RE-011-i3922-evm-rpc-method-map-insert
(cd $d && sha256sum -c MANIFEST.sha256)
python3 -B $d/verify.py
sh $d/build.sh NEW_DIRECTORY
PYTHONPATH=$d python3 -B $d/extract.py 'NEW_DIRECTORY/target/release/deps/evm_rpc_mi-*.rcgu.o' OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
```
