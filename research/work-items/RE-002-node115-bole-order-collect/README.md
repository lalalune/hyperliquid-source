# RE-002 spot orders of the lending book: Vec::from_iter over filter_map

Component `exchange` (dependency `rust-alloc`), issue #11390. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which source compiles to the complete FDEs 0x5b2eae0..0x5b2ee49 and 0x5b31b30..0x5b31e99 (873 B each)?

Result: one compiled body is relocation-qualified against both copies: 1,746 bytes in extent, 1,620 raw-equal,
19 relocation fields each, every field reaching the referent listed in `census.py`.

## Observations

* Both copies are the same code apart from rel32 displacements. Each is called once: 0x5b2eae0 from 0x54c1322,
  0x5b31b30 from 0x54b4db0 (`offline.log`, last command).
* The iterator argument is 0x38 bytes: a `vec::IntoIter` of 24-byte items with no element drop (only the buffer is
  freed, size `cap * 24`) and 24 bytes of closure state at +0x20.
* Each element comes from a call to 0x5a31270 with (sret, pointer to a slot that holds the address of the closure
  state, item). The result is 0x288 bytes; first word 2 means none. 0x5a31270 is the 973-byte body that
  [RE-010-node115-exchange-bole-order](../RE-010-node115-exchange-bole-order/) rebuilds (`order_token`, caller
  location `l1/src/exchange/impl_bole.rs` 384:35).
* The first element is moved into a whole 0x288-byte stack slot before `malloc(0xa20)` (4 elements). The unwind
  paths call drop glue 0x5b13310 on that slot and the Vec drop 0x5b10f10.

## Inferences

* The source is `items.into_iter().filter_map(closure).collect::<Vec<_>>()`. The closure captures three references
  (24 bytes); its `<&mut F as FnMut>::call_mut` shim stays out of line because both inlined `next` calls use it.
  The harness writes the closure body as in the RE-010 probe.
* The element type has drop glue. With the same 648-byte layout and no drop glue, SROA splits the element and the
  body is 843 bytes (control `nodrop`). The stand-in `Outcome` therefore carries four `Option<Vec<[u8; 32]>>`
  fields. Its drop glue is not the 0x5b13310 body and gets no credit; only the two from_iter bodies are compared.
* Element, item and closure types are stand-ins whose sizes and niches are taken from #115. All names are inferred.

## Build conditions

The harness is the [reduce-only sweep](../RE-002-node115-reduce-only-sweep-collect/) workspace (rustc 1.95.0, thin
LTO, jemalloc) with `l1/src/bole.rs` (probe types, closure, two callers) and `l1/src/bole_out.rs` added, and
`hl_i3908_p02a_l1` at 16 codegen units. Controls (`controls.sh`, sizes in bytes): 8 units give 872, 5 units inline
the body into its caller, no drop glue gives 843. Declaring `Outcome` next to the closure (`samemod`) also gives
873 bytes; those bytes were not compared. The shims in this harness (1,218 B) differ from 0x5a31270 because
`Outcome` changed; they are not compared and get no credit.

## Reproduce

Needs rustc 1.95.0 and the vendored crates under `src/`. No captured code is run.

```sh
bash research/work-items/RE-002-node115-bole-order-collect/build.sh work/bole-order-collect
python3 research/work-items/RE-002-node115-bole-order-collect/census.py --write work/bole-order-collect/a work/bole-order-collect/b
python3 research/work-items/RE-002-node115-bole-order-collect/census.py
bash research/work-items/RE-002-node115-bole-order-collect/controls.sh work/bole-order-collect-controls
```

No gate changes. A third copy of 878 bytes at 0x231d2e0, which calls the other shim copy 0x2c80670, is not compared here.
