# RE-002 i3929: rmp-serde collect_seq over an IndexMap of (address, address) pairs, tuple writer inlined

Issue 3929 (module issue 11389), node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Toolchain rustc 1.95.0, node release profile (lto = "thin", opt-level 3, overflow-checks, default codegen units).
Static analysis only. The captured node was not executed.

## Question

The 1,270-byte shape at 0x21f9730 (copies 0x415d040 and 0x2263f50) is `<&mut rmp_serde::Serializer<&mut Vec<u8>, C>>::collect_seq`
over an IndexMap entries vector with 48-byte buckets (hash 8, key at +8 and value at +28, both 20 bytes with alignment 1),
with the `(&K, &V)` tuple serializer inlined: a `Tuple` buffer, two calls to the address element writer 0x2297f40 and
`Tuple::end` 0x22997f0. 0x21f9730 has one caller, the `SubAccountTrackerRmp` struct serializer 0x274c780; 0x2263f50 has
one caller, the `AgentTrackerRmp` struct serializer 0x2897160.

## Observations (`offline.log`)

- `harness/s10` is the harness of `RE-002-i3929-rmp-address-pair-seq` with two changes: the `IxSeq<Address, Address>`
  struct (`a7::S`) is no longer nested in a `Vec` (so the `(&Address, &Address)` tuple serializer has one caller and is
  inlined), and `run()` reserves a `Vec<u64>` and a `Vec<[u64; 3]>` (so `RawVecInner::reserve::do_reserve_and_handle`
  keeps its element size and alignment arguments, `mov ecx, 1; mov r8d, 1` before the call as in node 115; without
  these users the body is 1,259 bytes, the same except for those two instructions).
- `verify.py --build` compares every compiled function of a published crate (rmp-serde, serde_core) with each node 115
  function that has no window yet, or only an automatic copy entry: whole FDE extent equal outside relocations, at
  least 128 fixed bytes, every relocation consistent with the compiled symbol, one node address per compiled symbol.
- 4 node 115 functions agree, from 2 compiled bodies:

| bytes | copies | starts | compiled function |
|---|---|---|---|
| 1,270 | 2 | 0x21f9730 0x415d040 | `collect_seq` over `&IndexMap<Address, Address>` class, `&mut Vec<u8>` writer |
| 365 | 2 | 0x531faa0 0x5320a80 | rmp-serde `Tuple::serialize_element` |

- A second build and a build of the packet copied below another root reproduce 4 of 4 records. The same harness
  built with one codegen unit reproduces 0 of 4.
- `--register` registers 4 new windows (3,270 bytes; 3,076 raw-equal, the rest in relocation fields) in
  `research/byte-windows/dep-vendored-crates-06.json`. `overlaps.py` prints nothing.

## Not matched

- 0x2263f50 has the same bytes outside relocations, but its key and value go to two different element writers
  (0x2297f40 and its twin 0x2297dd0; 0x22962a0 and 0x2296810), so in node 115 key and value are two different 20-byte
  types. The compiled body uses one symbol for both and fails the one-address-per-symbol rule; no window is claimed
  for it here.

## Limits

- `Address` is a layout class for both key and value (20 bytes, alignment 1, written by the shared address element
  writer); which node maps these are (fields of `SubAccountTrackerRmp` and `AgentTrackerRmp`) is inferred from the
  callers, not from field strings.
- Only code of published crates is credited, under `dependency` vendored-crates.
