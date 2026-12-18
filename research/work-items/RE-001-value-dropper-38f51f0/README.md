# RE-001 #3906 · BTreeMap value guard at 0x38f51f0

Foundation rust-core dependency. Static Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bf7b68e049. Bounded question: which cleanup receives the value
address from both tree destruction and the unwind guard?

## Reproduce

From the repository root, on Linux with fresh work directories. No linked
executable. Independent MIT model, existing RE-001-node115-l1map-sampler
allocator, existing RE-001-node115-fam-a-type-drop-glue lockfile for the
vendored indexmap 2.7.1 and hashbrown 0.15.2. Comparison adapted from
RE-001-market-cleanup-38ff0f0 and RE-001-map-evm-state-378eb40.

```sh
p=research/work-items/RE-001-value-dropper-38f51f0
rustc +1.95.0 -Vv
cargo +1.95.0 -V
c++filt --version | head -1
python3 -c 'import elftools,sys; print(sys.version.split()[0], elftools.__version__)'
sha256sum research/work-items/RE-001-node115-l1map-sampler/jem.rs research/work-items/RE-001-node115-fam-a-type-drop-glue/harness/Cargo.{toml,lock} src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2/src/raw/mod.rs
bash "$p/build.sh" dropper-a
bash "$p/build.sh" dropper-b
python3 -B "$p/census.py" work/dropper-a work/dropper-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Capture initially added --write. Initial registration only used
`python3 -B "$p/register.py"` then `make catalogue`. See offline.log for
versions and output, bodies.bin for the unlinked function and census.json
for raw target bytes, hashes, call sites, masks, helper records and CFI.

## Evidence

ELF VA [0x38f51f0, 0x38f5381), complete .eh_frame range. Both 0x38f29b6
in 0x38f2960 and 0x3930d11 in 0x3930c40 pass node +272 +72 times the
index after the 24-byte key cleanup. The compiled symbol is the
drop_key_val Dropper for the value. The first three small tags return,
3 releases byte storage when allocated, 4 walks 72-byte elements via
0x3d8e3c0. The remaining path releases the hash index, drains buckets
via 0x3da5e40, then releases storage at 104 bytes per bucket. Cleanup
at 0x38f5328 calls 0x38ec550. This fits a JSON-like recursive value with
an insertion-ordered object. Field spelling, scalar semantics, concrete
crate of origin and mapping to user-visible types remain inferred.

## Implementation and comparison

Two independent directories using rustc 1.95.0, ThinLTO, overflow checks
and five codegen units. One complete STT_FUNC, zero raw-identical, one
relocation-qualified, zero unmatched. 352/401 bytes raw and 349/349
outside 13 four-byte PC32, GOTPCREL and PLT32 fields with addend -4.
Each resolves to a checked destination. The two Location records match
hashbrown source coordinates with different vendor roots. _Unwind_Resume
is checked through PLT and panic and free through GOT. Matching CFI in
84-byte FDEs outside placement, 48 LSDA bytes identical. Each shifted
start, short or long extent, single-bit change at every byte and a masked
redirect of the first element call to the guard itself fails validation.

## Results and limitations

Both builds reproduce the saved records. The 116-byte bucket drain and
86-byte vector drop match outside their relocations. The five-unit element
helper is 417 vs 273 bytes. Four units separately reproduce the 273-byte
element including both recursive destinations and the transfer to 0x3d81c40.
No combined build claim. No helper credit or gate change. No vtable load
in the measured guard. Further bucket and IndexMapCore closure, allocator
and panic implementations, personality/CIE, final placement and runtime
effects remain open. Next check whether one partition can reproduce both
guard and recursive element with their observed targets.
