# RE-005 · Order payload cleanup at the decoder and batch handler

Issue #3912, action-wire. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. Static analysis only.

## Question

Does the decoder release the same two vectors as the batch consumer? The
[order admission analysis](../RE-010-node115-order-admission/README.md)
identifies the decoder at 0x571e250. Three direct calls at 0x571f578,
0x571f5af and 0x571f5c7 go to 0x57aa380. The [timed order consumer](../RE-010-node115-order-batch-handler/README.md)
at 0x5561980 calls 0x5636640 at 0x5564f1d. The verifier checks those
edges and three additional callers against the target FDEs.

Both 61-byte functions first test the capacity at +0 and release the
allocation at +8 with a 56-byte stride. At +24 the second vector's
capacity selects the absent-builder niche (the high bit alone), zero
capacity or a tail release of the pointer at +32 with a 32-byte stride.
Both releases pass zero flags. The element and field sizes come from
the independently authored OrderAction, Order and SubBuilder types in
`src/node115-alt-trading-action-deserialize`. The probe checks the two
offsets and both strides at compile time. The type inference depends on
the caller evidence as well as the machine code.

## Comparison

The two disjoint rust-core dependency windows are 0x5636640..0x563667d
and 0x57aa380..0x57aa3bd, with exclusive ends. One linked STT_FUNC
supplies the 61 bytes in `bodies.bin`. Neither target is raw equal.
Each agrees at 55/61 raw bytes and 53/53 bytes outside the operands.
The combined counts are 110/122 raw and 106/106 outside four fields.
CFI and LSDA agree under the [vote verifier's rules](../RE-005-node115-wire-high-vote-drop/README.md).

For each copy, +24 and +55 are four-byte GOTPCREL displacements, first
an indirect call and then an indirect jump. The compiled RELA entries
name `_rjem_sdallocx` with addend -4. On the stripped target the instruction
forms and RELATIVE relocation at GOT slot 0x64df4a0 identify the same
destination at 0x635de30 for both operands. Both images resolve their
own displacements and GOT entries. The allocator comparison covers its
165-byte body outside four independent operands. No allocator credit,
transitive closure, action encoding or acceptance gate is claimed.

## Offline replay

Use Linux x86-64, Python 3.12 with pyelftools 0.33, GCC 13 and rustc
1.95.0 (59807616e 2026-04-14). The temporary workspace uses the locked,
vendored dependencies, Rust 2021, ThinLTO, 16 units, opt-level 3,
overflow checks and tikv-jemallocator 0.6.0 with stats and profiling.

```sh
p=research/work-items/RE-005-node115-wire-high-order-drop
python3 "$p/verify.py"
python3 -m unittest -v tests.test_wire_high_order_drop_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Each of the two links starts with an empty Cargo home and output tree.
The verifier rejects changes to either stride or either GOT displacement
in a private view of each image. Offline tests also reject a shortened
extent, wrong relocation kind and wrong allocator symbol. Raw differences,
unwind comparisons, destination addresses, controls and helper hashes
are in `records.json`. See `offline.log` for the replay and tests.
