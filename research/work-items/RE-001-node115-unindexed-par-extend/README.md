# RE-001-node115-unindexed-par-extend: three copies of rayon's Vec::par_extend match outside relocations

Issue #11390. Target node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Claim status: observation (byte comparison of three complete FDEs). Row types and closures are stand-ins.

## Result (from [offline.log](offline.log))

Three windows, 2,303 bytes, 2,136 raw-equal, dependency vendored-crates (rayon 1.10.0):

| Window | Bytes | Raw-equal | Rows | Component | Caller |
|---|---:|---:|---|---|---|
| `0x3d9cb20..0x3d9ce5a` | 826 | 768 | 104 bytes, own a Vec | foundation | `0x3c6d940` (map from a parallel iterator) |
| `0x3d9ce70..0x3d9d15c` | 748 | 693 | 32 bytes, no drop | risk | `0x3bfb650` (distribute_to_existing_token_holders) |
| `0x3d9e0b0..0x3d9e389` | 729 | 675 | 56 bytes, no drop | foundation | `0x3c6dc40` (map from a parallel iterator) |

The owner table lists all three as `sysroot:core`, because the only library Location in them is core's checked sum
(`iter/traits/accum.rs:204`). They are rayon code: the unindexed branch of `<Vec<T> as ParallelExtend<T>>::par_extend`,
which collects a `LinkedList<Vec<T>>` through `bridge_producer_consumer::helper`, reserves the summed length and
appends each vector.

## What made them match

RE-007-node115-risk-rank-scan and RE-001-node115-parallel-row-scans built this function with 713 and 826 bytes, not
equal. In #115 the function copies 24 bytes of iterator (slice pointer, length, one word), so the closure
of the `filter_map` holds **one** reference. The earlier scans hold three or four. With one reference the 104-byte
form is equal, and so are the other two.

## Observed and open

- Every field was decoded from #115. The list, the growth function, `global_registry`, `_Unwind_Resume`,
  `memcpy` and the panic Location agree with the rebuild.
- The scan helpers called at `0x3ebf5a0` (710 bytes) and `0x3ebe180` (618 bytes) have the size of the rebuilt helper
  but not its bytes; both are registered by other packets. The helper at `0x3ec09f0` has 768 bytes against 618 here and
  is still open: the closure for the 32-byte rows is a stand-in.
- `0x5bbd780` (thread-local accessor of rayon-core, 17 bytes) differs in its thread-pointer offset.
- `_rjem_sdallocx` is C code and is not in this build.

## Not matched

[variants.log](variants.log) lists the bodies of equal size that a sweep over 3 to 24 codegen units gave for the open siblings:

- `0x3d9dda0` (774 bytes, 22-byte rows over `Either<Chain<..>, vec::IntoIter<..>>`): with a zero-sized closure after the
  chain in `rows22` (`.map(|(user, words)| (user, words))`), 12 or more units give 774 bytes that differ in 4 bytes, the
  order of two stores.
- `0x231e120` (757 bytes, 24-byte rows over a Vec of ids): [rows24.rs](probe/variants/rows24.rs), built as its own binary,
  gives 757 bytes at 5 units and 24 bytes differ. #115 passes a copy of the iterator to `0x2a03d80`, the build passes
  the original.
- `0x3d9d790` (765 bytes, 56-byte rows that own a map): #115 calls `Vec::drop` (`0x3da66a0`) out of line for the emptied
  vector. No build reproduced that.

## Build context

8 codegen units for the probe and 256 for its dependencies. 5 units gave the same three bodies. The other four scans in
[main.rs](probe/src/main.rs) do not match #115 but belong to the codegen-unit split. No link was made and no gate is
requested.

## Reproduce

Rust 1.95.0, sources vendored in this repository, no download, nothing is run.

```sh
d=research/work-items/RE-001-node115-unindexed-par-extend
sh $d/build.sh work/unindexed-par-extend
python3 -B research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py --packet $d \
    --verify work/unindexed-par-extend/objs
python3 tools/run_tests.py --only test_unindexed_par_extend_115.py
```
