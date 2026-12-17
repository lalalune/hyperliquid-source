# RE-007 #3920 #115 Main guard parent binding

Worker nested-dex-registry-011, dex-registry, Linux x86-64 node #115.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue base `9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512`.

Where does the enclosing row supply the two unsigned values serialized by
`src/dex-registry/identity/recent_oi_guard`'s matched Guard specialization?

## Evidence

- Change types: non-ui
- Test results: Boat Linux AMD64. [probe.log](probe.log) records the release test. [offline.log](offline.log) records the static replay including four rejected mutations.
- Proof of change: [prior guard placement](../RE-007-node115-part-dex-registry-03-proof/README.md) binds the inner encoder. This packet follows three earlier edges through a row writer and a key adapter, composing the source offsets through the two write_uint calls. No implementation bytes added.
- Runtime logs: Offline only. Python 3.12.3, Capstone 5.0.7 x86-64 Intel syntax with detail, pyelftools 0.32. No captured execution.

Run at the repository root with Bash.

```sh
make doctor
make verify
cargo +1.95.0 test --release --offline --locked -j2 --manifest-path src/dex-registry/identity/recent_oi_guard/Cargo.toml --target-dir work/011build
p=research/work-items/RE-007-node115-nested-dex-registry-011-proof
python3 "$p/verify.py" >work/011replay
diff -u "$p/offline.log" work/011replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

All addresses are ELF VAs. The replay parses five indexed .eh_frame records
directly and traverses instruction boundaries from each entry. The loop at
0x226cbc0 scales the count by 0x510. At 0x226ce1b it calls 0x274fba0 with
rsi = r14 and rdx = r15. Returning to that call through the loop requires
the r14 increment by 0x510. Define row and writer at this call boundary.

At 0x2750112 the row writer passes row+0x378 in rdx and writer in rsi to
0x282fca0. When writer[0x1b] equals one, the adapter emits a3 6d 6f 68
(fixstr omh). Otherwise it skips those stores. Both paths tail-jump at
0x282fcf3 to 0x2bc2700 with rsi = row+0x378 and rdx = writer.

Equality of the first qword there to 0x8000000000000000 selects the path
writing Main. The unequal successor cannot reach 0x2bc2864. The guard
argument is another +0x48. The target guard matches all 521 bytes of the
prior placed.hex without masking. At 0x2c7df3e and 0x2c7dfae the same
writer pointer reaches 0x25e9f10, with qwords from row+0x3c8 and row+0x3c0
respectively. The first call dominates the second. The log gives raw bytes
for the decisive instructions. The verifier intersects register facts at
joins, kills volatile facts at calls under SysV AMD64 and follows reserve
branches. After digest verification it flips one bit in each of four separate
in-memory copies and requires a specific structural or data-flow rejection.

## Interpretation and limits

The stride and niche agree with the [clearinghouse walk](../RE-007-node115-dex-registry-clearinghouses-identity/README.md).
Together with the child projection and production schema this identifies
Main.reset_recent_oi_bucket_guard.last_bucket at +0x3c8 and bucket_millis
at +0x3c0. The child retains serde 1.0.229 and rmp-serde 1.3.0 serializer
specializations. Its Probe emits unit. Only the test uses dex-registry as
a dev dependency, comparing 220 modeled encodings to schema.rs. This does
not establish a nonzero period invariant or native Rust type.

The seed list is empty. The base catalogue lists the outer loop and Main.
Coordinator leads for independent matching are [0x274fba0,0x27502ec) and
[0x282fca0,0x282fd53). Neither is claimed as a rebuilt window here.
The separate call to 0x27502f0, other guard callers, indirect destinations,
exception edges, memory aliasing and runtime path feasibility remain open.
Initial traversal attempted fallthrough beyond the loop FDE at 0x226cf67.
Replay stops at its final call to 0x63f0a50 without inferring return behavior.
No gates changed. Next compare the alternate row specialization's field path.
