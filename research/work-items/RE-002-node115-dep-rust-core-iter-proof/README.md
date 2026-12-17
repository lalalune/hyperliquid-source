# RE-002 #3929 · rust-core iterator cleanup on Linux x86-64 node #115

Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed against base `1ea8993f74015a72e62f4db038bac89fd5754044`.

## Coordinator candidate

Replace the comparison for `node115-i3929-hse2-28286e0` in place.
The complete FDE [0x28286e0, 0x28287a0) is already counted. Its
RE-002-i3929-harness-same-extent-wave2 candidate drops a mapped iterator
of indexmap buckets. Rechecking bodies.bin against the ELF gives 167/192
raw and 167/168 outside relocation fields. The only residual is +44,
the immediate of add rdi, 0x28. The previous candidate adds 0x10.

The independent Rust release function gives 168/192 raw and **168/168**
outside the six compiler RELA fields. See offline.log for raw hex,
target hash and edges. Mask only four bytes each at decimal offsets
62, 104, 141, 174, 182 and 188 (PLT32 or GOTPCREL with addend -4).
No bytes patched. This would add one qualified dependency comparison,
one raw matching byte and zero new extent. No gate changes.

## Observations

The ELF has direct calls at 0x1c59de7 and 0x1d35187. The verifier decodes
both from their FDE starts, checks the shared CIE and FDE pointers and
compares the iterator and helper exception tables. The loop reads cursor
and end at +8 and +24, advances 96 bytes per element and passes the
interior pointer at +40 to 0x24716c0. The exception path continues with
the next element. Both capacity checks guard sized deallocation via
0x64df4a0, with capacity times 96 and zero flags. Cleanup reaches
_Unwind_Resume@plt or the panic slot. Symbol interpretations for the
internal slots agree with the existing catalogue entries at 0x635de30,
0x1680cab and 0x1680c10. Only the unwind import has a checked dynamic name.

The helper has its own prior exact comparison (node115-rsc-24716c0).
Our separate 730-byte build leaves 18 differences outside six relocations,
all in three reversed instruction pairs. No instruction normalization
or new helper credit. Its location reference points to Rust btree
navigate.rs line 600 column 48. The default allocator trial produced
164 bytes with free calls. A trial with BTreeMap<[u8;2],[u8;1]> also
gave a 730-byte helper but additional non-relocation differences.

## Interpretation and limits

RE-002-node115-vendor-inventory inventories z_vendor and z_forks paths.
It supplies no rust-core/iter crate pin. The compiler stamp and
RE-002-build-provenance commit path agree with installed rustc 1.95.0
59807616e1fa2540724bfbac14d7976d7e4a3860. The probe uses its shipped
core and alloc generics (MIT/Apache-2.0), a private layout representative,
and the wave-five allocator choice tikv-jemallocator 0.6.0 with
tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7.
Cargo.lock pins the offline inputs. Dependencies retain upstream licenses.

Map over Vec IntoIter is compatible with this drop glue. Other adapters
can erase to the same cleanup. The original type, closure, graph, build
flags and presence or absence of private forks remain unresolved. This
is static evidence only. Neither the probe nor the node is run.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. Replay from
the repository root with Python 3, Capstone, pyelftools, the cached locked
crates and native build prerequisites. Use a dedicated work/iter-proof
directory for the saved objects. The verifier invokes Cargo release ThinLTO
with overflow checks, --offline --locked -j2 and RUSTFLAGS="-C save-temps".

```sh
d=research/work-items/RE-002-node115-dep-rust-core-iter-proof
python3 "$d/verify.py" > work/iter-replay.log
cmp "$d/offline.log" work/iter-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: offline.log records the prior discrepancy, new object,
branches, relocation destinations and rejection of the rebuilt body
corrupted by restoring the old field offset.
