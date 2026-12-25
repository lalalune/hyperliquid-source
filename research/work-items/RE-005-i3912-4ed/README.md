# RE-005 #3912 · Seven sequence-map readers at the action-wire inventory boundary

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The work started at `3ec973d625a1aced38545d4d46000651ed099323`.

## What the inventory left open

The [mapped action-wire inventory](../RE-010-node115-action-wire-mapped-inventory/inventory.tsv)
lists seven `action_wire_bracketed_uncompared_fde` entries investigated here. Each has a single
direct caller. Reading the caller's callers identifies exchange, orderbook, fees and shared nonce
consumers. The implementation matches the shared first-party sequence-map visitor used in
[the foundation readers](../RE-005-node115-seqmap-cautious-readers/). Spatial bracketing
alone would overstate first-party action-wire coverage.

| Reader | Caller | Pair model | Consumer | Bytes | Raw equal | Fixed equal | RELA |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| 0x4ed74f0 | 0x4ab4480 | Address, NonceSetV | l1-shared | 910 | 827 | 824 | 20 |
| 0x4ed87c0 | 0x49ea770 | User, UserCloidTracker | exchange | 1,413 | 1,311 | 1,307 | 25 |
| 0x4ed9090 | 0x4923c60 | Oid, BookOrderKey | orderbook | 673 | 604 | 601 | 18 |
| 0x4edcf20 | 0x4c08c60 | Oid, Cloid | exchange | 693 | 624 | 621 | 18 |
| 0x4ee08d0 | 0x4ab4480 | Address, NonceSetV | l1-shared | 988 | 900 | 894 | 22 |
| 0x4ee1950 | 0x49438a0 | User, UserData | orderbook | 1,186 | 1,097 | 1,092 | 22 |
| 0x4ee2410 | 0x4b28ef0 | User, FeeUserState | fees | 1,127 | 1,034 | 1,029 | 23 |
| Total | | | | **6,990** | **6,397** | **6,368** | **148** |

These totals measure the seven comparisons before registry deduplication. Revision `b1d4f373ff`
already has an action-wire entry for 0x4ed74f0 in the P05 state drops packet. The other six
span 6,080 bytes, with 5,570 raw and 5,544 fixed equal. Retain both paths for review and
count each target byte once.

## Observations and inference

* The FDE at 0x4ed74f0 calls the MessagePack pair reader at 0x4bbfaa0. The six others match
  Serde `SeqDeserializer` over copied slice bytes with the rmp-serde error type. Those six
  call `TupleVisitor::visit_u8` and have a counter overflow path at `serde_core/src/de/value.rs`
  line 1096, column 17. The source path prefixes differ. The capacity bound and two overlapping
  immediate stores spelling `duplicate key` agree. The zero-capacity path references an empty
  hash table with a pointer to sixteen 0xff bytes.
* The model bounds allocation by the smaller of the available size hint and 1 MiB divided by
  the pair size. A missing hint gives zero. The insertion result rejects duplicate keys.
  Two Oid cases use the OrderId builder. The other five use RandomState. These are type and
  semantics inferences from the compiled reader, its inputs and the linked destinations.
  Aliases, wire names, source organization and the precise upstream versions remain open.
* Direct E8/E9 hits were decoded from the owning FDE start in the captured .text section.
  No R_X86_64_RELATIVE slot resolves to any of the readers or immediate callers. The recorded
  upstream functions are 0x4a92560 for shared nonces, 0x4be68a0 and 0x489fc10 for client
  order identifiers, 0x49c4280, 0x4ad3210 and 0x4b413c0 for orderbook state, and 0x4a95b10
  for fee state. There may be indirect users. See `callers` and `grandparents` in records.json.

## Compiler and byte evidence

The pinned [RE-008 state harness](../RE-008-fam-a-order-decoders/state/) and
[fee patch](../RE-005-i3912-seqmap-fee-readers/fee.patch) supply existing Rust models and their
offline dependency graph. `prepare.py` selects six concrete map types. Two equivalent forms
of the bounded preallocation helper give different register assignments. The original
`min` expression produces the MessagePack reader, while an explicit bound comparison produces
the other six. The opposite build shortens 0x4ed74f0 and 0x4ed87c0, changes the size-hint
and TLS register selection in three more and reproduces the Oid pair twice. These alternatives
are recorded per body. The scratch copy of indexmap 2.10.0 has an inline hint on
`IndexMap::insert_full` and an always-inline hint on the corresponding core method. The hints
keep the call direct and avoid an extra 20-byte key copy. They are compiler controls.

Two independent locked offline builds gave identical SHA-256 hashes for all ten post-ThinLTO
objects. `build.sh` specifies Rust 1.95.0, optimization level 3, checked arithmetic, v0 symbols,
five application codegen units and a 16-unit ThinLTO driver. The final link command is a no-op.
`bodies.bin` concatenates seven untouched whole STT_FUNC sections from these ET_REL objects.
`records.json` preserves symbols, object offsets, section numbers, comparison offsets, the
148 original zero-filled four-byte RELA fields and target resolutions. The complete unwind
ranges, normalized CIE and CFA programs, personality, LSDA and decoded sites agree. The
normalization removes link addresses through the repository's unwind reader.

Of 593 unequal bytes, 569 fall in the 592 original operand bytes. Another 24 occur in the 30
instruction bytes preceding ten GOTTPOFF fields for RandomState keys. The repository's
`gottpoff-ie-le` validator checks the register and opcode transformation and the comparison
also verifies the signed TLS displacement of -0x450. The seven-byte instruction pairs are
preserved in `checks.tls`. Excluding exactly those 622 bytes gives 6,368/6,368 equal.
Moving a callee or changing an addend is rejected even where the operand mask would hide it.

## Independent helper checks and limits

All named call destinations were checked, including internal GOT slots, memcpy and the
`_Unwind_Resume` PLT import. Nineteen distinct generated direct callees agree on fixed bytes.
The six `insert_full` symbols generated here have different lengths from the target.
Their target functions were separately rechecked against the existing
[nonce](../RE-001-node115-l1-nonce-pairs/), [Oid](../RE-001-node115-l1-oid-pairs/),
[exchange](../RE-008-alt-exchange-book-multi/), [fee](../RE-001-node115-l1-fee-insert/)
and [Wave 21](../RE-002-node115-indexmap-wave21-wrappers-link/) evidence. The last uses a
separately linked indexmap 2.7.1 model. No helper is added to these seven windows.
The checks do not establish a single linked build, original source identity, full runtime
semantics or a completed component gate. No captured executable was run.

## Offline replay from the repository root

Use fresh output directories, the pinned toolchain and Capstone for the full direct-call scan.
The archive-only command needs Python and the authenticated artifact. The full build check
compares complete object hashes as well as the selected symbols. Rust embeds absolute vendor
paths in other sections of the object. A different checkout location may therefore change the
whole-object hashes even when the selected symbols are identical.

```sh
p=research/work-items/RE-005-i3912-4ed
bash "$p/build.sh" work/seqmap4a >work/seqmap4a.log
bash "$p/build.sh" work/seqmap4b >work/seqmap4b.log
cmp work/seqmap4a.log work/seqmap4b.log
python3 "$p/verify.py" work/seqmap4a --second work/seqmap4b
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_action_wire_4ed_115.py
```

`offline.log` records versions, object hashes in simple then explicit mode and the complete
comparison summary. The verifier also rejects truncated and oversized extents, fixed-byte
flips, corrupted TLS instructions, target displacements, relocation addends, destination
changes and corrupted unwind code or exception tables for every applicable window.
