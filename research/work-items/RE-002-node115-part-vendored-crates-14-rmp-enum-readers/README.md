# RE-002 · MessagePack enum readers of the state decoder (#3929)

Target: Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only. Addresses are ELF virtual addresses.

Question: which source and build give the `deserialize_enum` copies at `0x2f34720`..`0x2f3e40b`, which no earlier harness matched?

## Result

63 functions (36,311 bytes, 34,315 raw-equal) are `<&mut rmp_serde::Deserializer<ReadRefReader<[u8]>> as
Deserializer>::deserialize_enum` from rmp-serde 1.3.0. They match 33 compiled bodies outside relocation fields and are newly
registered in `research/byte-windows/dep-vendored-p14-rmp-enum-readers.json` as `vendored-crates`.

The same builds also match five other functions on this part list: `Deserialize for RawVlm` (`0x2bdd310`, `0x421ecc0`, `0x57cdde0`)
and the EVM block sequence visitor (`0x2f86900`, `0x47d9740`). Other packets registered them while this one was in progress, so
they are not registered or counted here (`already_registered` in `plan.json`).

## Observations

* The existing type libraries give shorter bodies than these targets (509 for 549, 534 for 572, 537 for 580).
  The first part of each body agrees. The difference is the discarded marker error on the unit-variant path: the target builds it
  on the stack and passes its address to the drop glue at `0x3025e80`.
* `0x3025e80` is `drop_in_place<std::io::Error>` in 209 bytes and takes a pointer. The shorter bodies go with a
  206-byte copy that takes the error by value.
* rustc copies drop glue into every codegen unit that uses it. With only direct calls in a unit, LLVM promotes the argument to a
  value. `keep.rs` adds one use of `io::Error` behind a vtable to the unit that holds the readers, through a trait implemented for
  `rmp_serde::Deserializer`. The copy then keeps its pointer argument, and the readers match.
* Control: with the harnesses unchanged, none of the 63 match, the glue has 206 bytes, and no
  549- or 572-byte reader exists (`--plain` run in `offline.log`).
* Incremental compilation also gives the 209-byte copy and the target sizes, but the reader for a two-variant enum then stores the
  end-of-input error in another order. That trial and a sweep of codegen unit counts were scratch work and are not logged here.

## Inference and limits

* Why the node keeps the pointer form is inferred. `keep.rs` is a stand-in for some other use of the glue in the same unit. No vtable
  in the linked node refers to `0x3025e80`, so the real use is not identified.
* The enum names in the labels are names in the harness. Enums with the same number of variants and the same result size share one body, so
  a label names the shape. Where a directly called function has another size in #115 than in the harness, the label says that the
  type is not established. `records.json` lists those 11 calls.
* Of 562 relocated operands, 14 are constants or jump tables with equal content. The other 548 are recorded but not compared. Of the
  direct calls into harness code, 281 reach a target function of the compiled size.
* 30 windows reuse a body that is already used at another address. No gate changes.

## Replay

```sh
p=research/work-items/RE-002-node115-part-vendored-crates-14-rmp-enum-readers
python3 $p/packet.py                                    # stored bodies, operands, negative controls
(cd research/work-items/RE-011-alt-evm-decoders/harness && cargo +1.95.0 fetch --locked)
python3 $p/packet.py --rebuild work/p14-enum-readers    # compiles the type libraries and compares again
python3 tools/run_tests.py --only tests/test_vendored_p14_rmp_enum_readers_115.py
```

The build uses the harnesses of `RE-008-alt-oracle-hip3-template` and `RE-011-alt-evm-decoders` unchanged except for `keep.rs`, `extra.rs` (state library only) and
the calls to them, with rustc 1.95.0, opt-level 3, overflow checks, thin LTO and 16 codegen units. Output is in `offline.log`.

A third build (`extra` in `plan.json`) adds `extra.rs` to the `RE-008-alt-oracle-hip3-template` state library: the eight-variant
HIP-3 star sub-deployer action enum (variant names from #115's field visitor at `0x444db70`) and a quorum status over
`VoteGlobalAction`. It matches two more readers, `0x2f367f0` and `0x2f3df30`; the label names the harness type of the same shape. Where both state builds match a target, the record keeps the `extra` build,
whose bodies for the 36 earlier state-library targets are byte-equal to the plain state build with `keep.rs`.

Next: the six readers in this range that are still open (`0x2f34460`, `0x2f39250`, `0x2f3aaa0`, `0x2f3b480`, `0x2f3c1b0`,
`0x2f3c870`) need enum types that these libraries do not have.
