# RE-005 #3912: the gas auction parameters as buffered content

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static comparison only; no target or built program was run.

Question: what do 0x28dde70 and 0x53a7cd0 (979 bytes each, complete FDEs) compile from? `RE-005-i3912-gas-params` reached
the size with a changed serde and a stand-in type, with one store out of order.

Answer: the derived `Serialize` of `GasAuctionChangeParams { d, s, i, m }` for serde's `ContentSerializer` with the error
type of rmp-serde, in two crates. serde is the vendored release, unchanged. All 879 bytes outside the relocation fields,
the exception table and the frame record are equal in both places. The ten callees that are compiled here all have the size
of the target.

`d` and `i` are `Option<Unvalidated<NonZeroU64>>`, `s` is `Option<Unvalidated<u64>>` and `m` is `Unvalidated<u64>`.

## What decides the code

- `GasAuctionChangeParams` is in another codegen unit than the field writers of serde. The writer for `d` and `i` is small
  enough to be inlined at link time; those for `s` and `m` stay calls (0x2511fd0 and 0x2514c00).
- `Unvalidated` is in the unit of the field writers. In a unit of its own the writer for `d` is too large to be inlined.
- The `Drop` of the field vector is in a third unit. In that of the parameters, LLVM keeps the pointer of the vector in a
  register during the drop; the target loads it again.
- The growth function of the field vector comes from another crate, so both calls go through the GOT.
- The inline hint on serde's field writer in the earlier packet caused the store out of order.

The target calls two copies of the destructor of `Content`, one in the two drop loops and one after a failed push. The
replay requires the same copies at the same calls.

## Inferences and gaps

- The names of the type and the fields are strings of the target. What the letters stand for is unknown.
- `src/weigh.rs`, the functions `weigh` and `src/vote.rs` are build devices and are not counted. They give the modules the
  size with which rustc groups them as above. The layout was found by search; how the modules of the target are named or
  divided does not follow from it.
- Callee bodies are not credited here.

## Reproduce

```sh
P=research/work-items/RE-005-i3912-gas-params-content
bash $P/build.sh work/gc-a
bash $P/build.sh work/gc-b
python3 -B $P/replay.py work/gc-a work/gc-b | diff $P/offline.log -
python3 -B $P/replay.py
python3 tools/run_tests.py --only tests/test_i3912_gas_params_content_115.py
(cd $P && sha256sum -c MANIFEST.sha256)
```

Tools: rustc 1.95.0 (ThinLTO, four codegen units, overflow checks), pyelftools, GNU c++filt. All crates are vendored in
this repository. The controls in the test change every byte outside the fields, move each operand, change the frame
record, the exception table and each name, and send a call to the other copy of the destructor.
