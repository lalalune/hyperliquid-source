# RE-008 · Consensus row drop, (u64, Value), two copies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x5b22940 and 0x57e35b0 (311 bytes each, one shape) drop a 0xb0-byte element. The callers are the
`Vec` drops 0x4f35a30 / 0x5b273d0 and the L1Map row drops 0x57dba60 / 0x585fa30.
This packet rebuilds both from source and compares the whole #115 FDEs.

## Evidence

Change types: non-ui

Test results: [offline log](offline.log): two fresh builds, both FDEs, 622 corruption controls.

Proof of change: [stand-in types and users](source/channels.rs), [upstream message crate](source/messages.rs)
(a byte copy of `RE-008-node115-consensus-identity-batch-18/source/messages.rs`),
[comparison](records.json), [unlinked body](rebuilt.hex), [script](verify.py).

Runtime logs: none. No captured execution, chain data or networking.

## Findings (observed)

| #115 FDE | Bytes | Equal outside relocations | Relocations | Outer callers |
|---|---:|---:|---:|---|
| 0x5b22940..0x5b22a77 | 311 | 268 raw-equal, all 311 after S + A - P | 14 | 0x4f35a30, 0x5b273d0 |
| 0x57e35b0..0x57e36e7 | 311 | 269 raw-equal, all 311 after S + A - P | 14 | 0x57dba60, 0x585fa30 |

- One compiled body serves both copies. Their relocations differ only in the out-of-line
  callees: the plain counted sender drop 0x5b0a910 / 0x57d6fe0 and the `Hv` drop 0x5b29300 / 0x57e5c90
  (each already registered on main as an exact or differing-callee copy).
- Shared edges: `list::Tx::close` for 24-byte values 0x581b8c0, GOT 0x64e4cb0 =
  `Arc<Chan<Numbered<Bytes>>>::drop_slow` 0x5a8b950, GOT 0x64e4ca8 = `Arc<AtomicU64>::drop_slow`
  0x5a8c0f0, GOT 0x64df4c0 = `panic_in_cleanup`, `_Unwind_Resume` 0x63f0a50.
- The relocation destinations are the #115 addresses named in `verify.py` (`COPIES`, `SLOTS`).
  Each is tied to a rebuilt symbol by name, and `verify.py` checks that the S + A - P result equals
  every #115 byte.

## Layout (inferred from the match)

`(u64, Value)` with `Value { p: (NonZeroU64, u64), o: Outputs, h: Hv, w: [u64; 4] }`. rustc places
`h` at +8, `p` at +0x48, `o` (batch-18 `Outputs`: numbered sender, 24 bytes, plain sender) at +0x58
and `w` at +0x90. Drop order is `o` then `h`, as in #115.

## Build (a device, not a claim about the crates of the node)

- Batch-15 recipe: the `messages` rlib with 3 codegen units, then the `channels` cdylib with 4 units, ThinLTO,
  overflow checks and vendored tokio 1.53.1 (`src/net-utils/vendor`). The GOT calls to `Arc::drop_slow`
  come from that two-crate split.
- `Hv` and the row type are defined in the cdylib. Here `Hv` wraps its fields in `ManuallyDrop` and has a
  `Drop` impl that drops them, so its drop stays an out-of-line function as in #115. Without it, the
  203-byte `Hv` drop glue is inlined into the row drop. Whether the type in the node has such an impl is
  not known; the bytes of the callee are the same either way.
- The row has to be a tuple `(u64, Value)`. A plain struct with the same offsets gives the same
  instructions with different register allocation (292 bytes in a scratch probe; see offline.log). The tuple
  shape fits the L1Map row callers.
- The other users in `channels.rs` are those of batch 18 plus `rows`, `rows2` and `hv_users`. They are stand-ins.

## Unknowns

- The real names of `Value`, its `u64` key, `p`, `w` and `Hv`. Labels say "stand-in names".
- Which first-party task owns the rows (the callers are L1Map and `Vec` drops). Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-peer-row-drop
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
```
