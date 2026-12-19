# RE-006 #3915 · Quote disable and user cancellation across spot books

Orderbook, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision 669267a1a0. Static comparison of four existing windows
using the MIT [Rust rebuild](../RE-006-node115-orderbook-fde-rebuild/lib_jem.rs).
No new extents or component gate changes.

## Observations

| FDE (exclusive end) | Validation peer | Book sweep | TWAP sweep | Flush | Raw | Placed |
|---|---|---|---|---|---|---|
| 0x55c46c0..0x55c49ba | 0x55c7e10 | 0x58f9f90 | 0x5a16b10 | 0x593cad0 | 713 | 762 |
| 0x55c49c0..0x55c4cba | 0x55c7b00 | 0x58fa5b0 | 0x5a17790 | 0x593be40 | 713 | 762 |

The token-state update at +0x12f precedes a collect at +0x162. The loop
removes the selected index at +0x1bb, calls the book and TWAP paths
at +0x204 and +0x219 and passes the pending batch to +0x23b. The rejection
path uses the unique 36-byte message at 0x7bc24b. See the
[earlier branch analysis](../RE-006-node115-orderbook-fde-rebuild/README.md).
The names and business meaning follow the diagnostic and data flow.

[verify.py](verify.py) recompiles all four full functions twice and requires
stable unplaced bodies, relocations and exception metadata. It reproduces
the prior candidate digests. Quote disable uses 15 ELF RELA fields per body and group cancellation uses 17,
addend -4, S+A-P. There are no masks. The following choices are
target-assisted. Earlier packet labels, candidate sets and pairings were
informed by disassembly. The verifier takes no displacement from the four
measured bodies.

* The call sites at 0x2c53550 + 0xc5, +0x12f and +0x1bb give lookup,
  insert and remove. Its LEA references the same unique error string.
  Its 403-byte collector is a negative control. The 398-byte
  [asset collector](../RE-004-node115-token-index-collect/README.md)
  at 0x5b7c5a0 is identified by the asset packet hash and FDE. No helper
  or twin gets new credit.
* For 0x55c7e10 use 0x50d7de0 and 0x55d6ab0 as witnesses. For
  0x55c7b00 use 0x50d7ca0 and 0x55d6d60. The first witness in each
  pair calls the same book cancellation at +0x97 and +0xeb and calls
  TWAP cancellation at +0x11d. It supplies the Location field at +0x134.
  The RELATIVE pointer and payload at 0x64b6660 resolve to
  `l1/src/books.rs` line 19 column 47. The second witness supplies
  the flush at +0x26d and event drop at +0x28e.
* The book cancellation selects the unique one of four
  [snapshot sweeps](../RE-006-i3915-user-snapshot-sweeps/README.md)
  with that call at +0x253. TWAP cancellation calls a finish routine at
  +0x4e5. Its address selects one of two spot
  [TWAP sweeps](../RE-006-i3915-twap-sweep/README.md) through both
  +0x1bb and +0x50b.
* Unique GOT RELATIVE slots for 0x635de30, 0x1680c10 and 0x1680cab
  supply sized deallocation, unwrap failure and panic during cleanup.
  The dynamic jump slot for _Unwind_Resume selects its PLT stub.
  The 32-byte CIE uses the personality cell at 0x64efa28. The FDE
  uses its CIE distance, initial PC and LSDA pointer. All four 84-byte FDEs
  and 52-byte exception tables compare exactly after placement.

## Group cancellation

| FDE (exclusive end) | Book cancel | TWAP cancel | Raw | Placed |
|---|---|---|---|---|
| 0x55c7e10..0x55c8115 | 0x58f40f0 | 0x5a1bcb0 | 722 | 773 |
| 0x55c7b00..0x55c7e05 | 0x58f46b0 | 0x5a1c770 | 722 | 773 |

After validation at +0x42 the all-books path copies the group's index
vector, then visits its books with reason 0x10. The two cancellation
calls at +0x1ec and +0x21a precede the flush at +0x23f. The original
macro compiled both unwraps with a shared Location symbol. That cannot
bind to two distinct addresses. In the temporary source only, the verifier
moves group lookup into an inline Rust function. The emitted text remains
unchanged and the two symbols now differ. The second Location comes from
0x2c55040 +0x256 and resolves to `l1/src/spot_meta.rs` line 119 column 33.
The same sibling validates through the GOT slot for 0x3c4a580. Other
slots use RELATIVE records for malloc and allocation failure and a
GLOB_DAT symbol for memcpy. The validation callee's meaning remains inferred.

[records.json](records.json) retains symbols, offsets, destinations, raw
differences and unwind bytes. [raw.bin](raw.bin) and [placed.bin](placed.bin)
follow table order. Each case rejects one mutation per body byte,
14 shifted destinations, a one-byte function shift and either the other
collector or a collapsed pair of panic locations.
The compiler emits build-local panic source paths and models several
callees as opaque boundaries. The Location binding is a semantic mapping.
This proves neither those data objects nor callees identical. Sweep stack
offsets, flush behavior, full allocator linkage and whole-ELF identity
remain open. Next compare the two flush implementations.

## Reproduce

Run from the repository root on Linux x86-64. [offline.log](offline.log)
records versions and output. No executable produced by the link is run.

```sh
p=research/work-items/RE-006-i3915-disable-quote
mkdir -p work
python3 "$p/verify.py" > work/disable-replay.log
diff -u "$p/offline.log" work/disable-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both temporary builds use the following commands, with SRC set to
the temporary copy of lib_jem.rs with the inline lookup above. The verifier writes the same
KEEP-only main as the original packet.

```sh
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes --crate-name ob_jem --crate-type=rlib -Crelocation-model=pie -Ccodegen-units=1 "$SRC"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes --crate-type=bin --extern ob_jem=libob_jem.rlib -Clto=thin -Csave-temps --emit=obj,link -Clink-arg=-Wl,--unresolved-symbols=ignore-all main.rs
```

Initial recording used `python3 "$p/verify.py" --write >"$p/offline.log"`.
Registration uses `python3 "$p/verify.py" --register` through
`tools/byte_windows_io.py`, retaining the prior candidates, then
`make catalogue`.

## Registry replay blocker

`test_registry_agrees_with_packet` failed before this placement on the
registry at 669267a1a0. Commit 87d57eba95 had placed four opposite-side
readers, retaining the original unlinked rows in `prior_candidate`.
The test still required the current source paths to be the original ones.
This also blocked replay of the four replacements here. The focused
test now checks each placed slice and its digest against the original
target identity, then compares the complete saved candidate to the
original FDE packet. Run `python3 -m unittest -v tests.test_orderbook_fde_rebuild_115`.
