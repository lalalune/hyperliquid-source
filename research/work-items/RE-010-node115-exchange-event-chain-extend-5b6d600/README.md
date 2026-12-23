# RE-010 #3915 · Vec<0x2c8-byte event>::extend_trusted over a chain of two options (0x5b6d600)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x5b6d600 (335 B FDE) is called at 0x55dead3 and 0x55deb63 inside the registered exchange windows
`node115-fp-exchange-publish-event-pair-55dea90` / `-55deb20` (single-pair ledger event publishers).
No window covered it. It is alloc's generic `Vec<T>::extend_trusted` for
`Map<Chain<option::IntoIter<X>, option::IntoIter<X>>, Event::V7>`, so the window carries
`dependency: rust-alloc` and is attributed to the exchange component of its callers.

## Evidence

Change types: non-ui

[lib.rs](lib.rs) models the layouts only: a 0x98-byte enum `X` whose largest variant starts with a
`String` (its capacity niche gives the other three variants 0x8000000000000000..02, `None` ..03 and
the exhausted chain half ..04) and a 0x2c8-byte `Event` with an 8-byte tag (variant 7 holds `X` at +8).
Variant names, field names and meaning are unknown. [main.rs](main.rs) holds the jemalloc allocator of
the RE-009 IntoIter packets. [record.py](record.py) builds `lib.rs` as an rlib with rustc 1.95.0
`-Copt-level=3 -Coverflow-checks=true -Ccodegen-units=5`, links `main.rs` with `-Clto=thin -Csave-temps`,
takes the post-LTO object holding `extend_trusted` and compares it with the native FDE.

| Native | Bytes | Non-relocation equal | Relocations bound |
| --- | ---: | ---: | ---: |
| 0x5b6d600 | 335 | 311 / 311 | 6 |

Relocation-qualified (not raw-equal: the six fields differ), newly registered as
`node115-fp-exchange-event-chain-extend-5b6d600`. Bound fields: `memcpy` through the GLOB_DAT slot
0x64df508 (twice, the 0x90-byte payload copies), `RawVecInner::reserve::do_reserve_and_handle`
0x5963a10 (already registered as `node115-coll-w12-5963a10`), the unwind drop 0x5b1b440 (in the build
the drop of the `Map<Chain<..>>`; that 0x5b1b440 is this drop is an inference from the call position,
it has no window), `_Unwind_Resume` 0x63f0a50 and `panic_in_cleanup` through GOT 0x64df4c0.
An opcode mutation is rejected and a destination mutation is detected. The 335-byte census over all
FDEs finds only 0x5b6d600. All numbers are in [offline.log](offline.log).

Build findings (from the controls, all rejected, see compiled.json):

- The target has `Chain::fold` inlined with the join and reload shape of a fold that was optimized
  out of line first. That needs the lib crate split into 5 codegen units plus ThinLTO across crates:
  4 units leave no `extend_trusted` symbol (inlined into its caller), 6 units give a 201-byte body
  with the fold out of line. A one-crate `--emit=obj` build (run 5 notes) gave 353 B or 237 B.
- The four `r` functions are partition devices (three `reserve` users and one `Vec<Event>::push`):
  without `r4`, or without `r1`..`r3`, the body is 201 B.
- A `u32` first field in any variant narrows the event tag to 4 bytes (`mov dword` instead of
  `mov qword` for the tag 7 stores; 335 B but not qualified).

Unknowns: the real types and names of `X` and `Event`; the real crate's codegen-unit split.

Reproduce: `python3 record.py --out <scratch dir>` (add `--write` to rewrite bodies.bin and
compiled.json). Test: `tests/test_exchange_event_chain_extend_5b6d600_115.py`.
