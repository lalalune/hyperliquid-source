# RE-006 #3915 · TWAP cancellation across both maps

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1cc684b138. MIT. Which orders feed the journal ahead of the two
DEX sweep flushes? All addresses are ELF VAs with exclusive ends.

## Static evidence

| Caller and call site | Cancel-all FDE | Collect | Finish | Next journal flush |
|---|---|---|---|---|
| 0x54db480 +0x14c | 0x5a10db0..0x5a1109e | 0x5b798d0 | 0x5a17dd0 | 0x593a7a0 |
| 0x54db710 +0x14c | 0x5a110a0..0x5a1138e | 0x5b798d0 | 0x5a18190 | 0x593b2f0 |
| 0x54db480 +0x1ba | 0x5a11390..0x5a1167e | 0x5b86af0 | 0x5a18550 | 0x593cad0 |
| 0x54db710 +0x1ba | 0x5a11680..0x5a1196e | 0x5b86af0 | 0x5a18840 | 0x593be40 |

[The caller comparison](../RE-010-dex-sweep-copies/README.md) left
fill_sub and fill_pool as helper roles. The first pair receives a tracker
at +0x188 within a 0x200-stride row from state +0x3ac8 or +0x4638.
The second receives state +0x3ce8 or +0x4858. The calls to finish
and onward to [take](../RE-006-i3915-twap-take/README.md) at 0x5a10250
or 0x5a10560 coincide with the [orderbook market sweeps](../RE-006-i3915-twap-sweep/README.md).
This ties these four roots to the same TWAP tracker. No ownership
claim for the DEX callers or generic iterators.

At root +0x2d and +0xfc the two maps at tracker +0x38 and +0x18
supply the outer iterators. Ring rows advance by 56 bytes. The chain
at rsp+0x78 has two 264-byte halves. Its collector uses next at
0x5ab8240 or 0x5ab8bd0 and size_hint at 0x5ab9560. See the
[iterator rebuild](../RE-009-node115-abci-user-chain-iterators/README.md)
for the 96- and 112-byte inner strides. The returned vector has a 32-byte
stride. At +0x250 the loop loads the ID at +24 and copies the 20-byte
user. It passes the word 0x8000000000000001 to finish at +0x286.
Normal release at +0x2a7 precedes the zero store to tracker +0x10
at +0x2ad. The landing pad at +0x2c7 releases the vector if allocated
and resumes unwinding without this store.

## Interpretation and limits

[cancel.rs](cancel.rs) adapts the MIT market sweep, including its heap,
allocator, map iterator and removal projection. The verifier copies the
unchanged digest-checked priority-range map. The chain snapshots every
secondary key followed by every live key, even for an ID present in both
maps. Each removal can prune a user before the next call. The final
heap clear discards stale entries and preserves capacity. Names and
payload types are inferred. The external Rust emit boundary models the
unresolved status and event work. Host tests keep an in-memory journal
and can inject an emission panic. Neither describes the native event ABI.

## Comparison and controls

Two fresh rustc 1.95.0 builds give one stable 750-byte symbol. Across
all target FDEs only these four match every one of its 730 bytes outside
compiler fields. Each has 736 raw-equal bytes and 750 placed. The five
signed PC-relative fields use #115 destinations and addend -4.
The verifier checks collector and finish edges, both sized-free GOT
references via RELATIVE at 0x64df4a0, and the _Unwind_Resume PLT jump.
No code masks. The 32-byte CIE, 84-byte FDE and LSDA agree after placing
the personality reference, CIE distance, start and LSDA displacement.
[windows.json](windows.json) retains original differences, helper
comparisons, placements, frame bytes and incoming xrefs. [unplaced.bin](unplaced.bin)
is the compiler body and [bodies.bin](bodies.bin) holds the four placed
copies in table order.

The local 505-byte collector has 97 differences outside its own fields,
including an extra allocator shim call. The iterator packet already
covers both collectors independently. Local finish is 320 bytes versus
955 or 750. Their code, journal flushes, allocator and unwind runtime
remain outside this comparison. No vtable operand in the roots. No helper
credit or gate change. Next resolve the finish paths' status and time copies.

Five host tests cover layout, duplicate IDs across maps, pruning with
mixed tree and deque representations, stale heap entries, unscheduled
live orders and interrupted emission. Each FDE has 750 byte mutation
checks, five wrong destinations including sibling routes, and four
malformed compiler input checks. Static only. No captured image executed.

## Reproduce

From the repository root with rustc 1.95.0, Capstone and pyelftools
(versions and results in [offline.log](offline.log)). Standard library
rlib, edition 2024, opt-level 3, PIC, overflow checks, save-temps,
256 codegen units and LLVM inline threshold 250.

```sh
d=research/work-items/RE-006-i3915-twap-cancel-all
mkdir -p work
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Regeneration uses `python3 "$d/verify.py" --write --register` and `make catalogue`.
