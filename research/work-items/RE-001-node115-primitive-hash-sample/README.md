# RE-001 #3929 · H160 and H256 Distribution sampling

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates. Base 9167f365fb with the lane's
RE-001-node115-genesis-account-cleanup comparator. ELF VAs throughout.
Which dependency owns the two unassigned S3 rows after the
[primitive-types run](../RE-002-node115-primitive-types-link/README.md)?

## Evidence

The .text FDEs at 0xfd7894 and 0xfd78e0 cover the following ranges.
Neither has an LSDA. Each ends with a return. Gaps before the next FDE
are excluded. [records.json](records.json) retains call sites, source
symbols, masks, raw difference offsets, hashes and helper records.

| Start | Exclusive end | Direct call | Raw equal | Equal outside fields |
| --- | --- | --- | ---: | ---: |
| 0x5bb8b10 | 0x5bb8e0b | 0x4230bb2 | 760/763 | 759/759 |
| 0x5bb8e10 | 0x5bb92d3 | 0x5a77751 | 1216/1219 | 1215/1215 |

The first caller at 0x4230ba0 passes its output pointer through and
returns it. The second, in 0x5a77350, passes r12 and loads two 16-byte
pieces from it at 0x5a77775 and 0x5a7777a. Both pass 1 in esi and a
stack address in rdx. The callees save the output pointer in rbx, load
r14 from 0x64ec1b8, and call r14 20 and 32 times respectively. Each
draw supplies a single low byte from a four-byte temporary.

The single object relocation per sample is R_X86_64_GOTPCREL +28,
addend -4. Only this four-byte field is masked. Both compiler records
reference the same OsRng fill_bytes symbol. The two target displacements
select the same slot, whose R_X86_64_RELATIVE addend is 0x5bbba70.
The independently emitted helper matches 121/156 raw and 112/112
outside 11 recorded fields (PC32, PLT32 and GOTPCREL). Its 36-byte
exception table matches 0x3fb56c. Panic location 0x64bd788 resolves to
rand_core-0.6.4/src/os.rs line 63 column 13. The helper digest also
agrees with the unlinked input of the [rand evidence](../RE-002-node115-rand-link/README.md).
Only the two samples receive credit.

## Inference and control

The fixed-hash 0.8.0 macro impl_rand_for_fixed_hash in src/hash.rs
implements Standard sampling by iterating over the hash bytes. Taking
the actual public Distribution::sample method addresses in sample.rs
retains the H160 and H256 specializations for OsRng. The evidence
supports these primitive-types 0.12.2 specializations. Retaining
H160::random and H256::random instead (control.rs) gives randomize
methods only 760 and 1216 bytes long, failing the extent test.
The replay also rejects a first-byte mutation, truncation and each
redirected displacement per body, plus an exception-table mutation
in the helper. No placement or target bytes enter objects.bin.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7, Rust 1.95.0 (59807616e), LLVM 22.1.2. Use the existing
primitive-types probe lock including rand 0.8.8 and rand_core 0.6.4.
The optional cargo fetch populates the cache. build.sh builds offline
with ThinLTO, overflow checks and eight probe units. Only intermediate
objects are read. No captured or probe executable runs.

```sh
set -eu
p=research/work-items/RE-001-node115-primitive-hash-sample
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-node115-primitive-types-link/probe/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/hash-sample-a work/hash-sample-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
```

Initial capture used --record then --register before make catalogue.
Two clean builds agree on objects.bin and records.json. No gate change.
Original lock and call-site source types remain open. The larger caller,
transitive imports, full error vtable, CFI and executable placement are
outside this comparison. Next establish the consumer of the H256 result
after the copy to rsp+0x180.
