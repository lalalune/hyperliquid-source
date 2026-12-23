# RE-002 #11389 p20: tokio 1.53.1 list::Tx::push for an 88-byte message (node #115 0x581a2d0)

- Component ID: `foundation`, dependency `vendored-crates` (tokio 1.53.1 `tokio::sync::mpsc::list::Tx::<T>::push`)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: project-authored harness (MIT) in `harness/`: tokio 1.53.1 (features `full`) and tikv-jemallocator 0.6.0 from the offline registry of the box, rustc 1.95.0 (59807616e 2026-04-14). The message type is a layout stand-in, not upstream or first-party source.
- Claim status: observation (byte comparison of one complete FDE against an independently compiled body, relocation destinations re-resolved from the binary) plus the inferences below
- Scope: one new window, 0x581a2d0..0x581a4e5 (533 B). No gate change.

## Observation (from #115)

0x581a2d0 is `list::Tx::push` with `find_block` inlined: block allocation of 0xb20 bytes (`mov esi, 0xb20`, align 8, allocator through the GOT), block header at +0xb00 (start index), +0xb08 (next), +0xb10 (ready bits), +0xb18 (observed tail), 32 slots of 0x58 bytes (`imul rax, r14, 0x58`), the message copied into the slot with inline `movups` (88 bytes), and an unwind path that drops the message with one out-of-line call (0x57e2970). 0x57e2970 drops a `Vec` of 0x28-byte elements whose Arc sits at element +0x20. The only direct call of 0x581a2d0 in `.text` is inside the FDE 0x5a6e1e0 (checked by `verify.py`, config `callers`), the send site described by `RE-008-slow-abci-block-sender-115`.

## Method

The matcher `build.py` and `verify.py` are those of `RE-002-i11389-tokio-mpsc-partials` (unchanged; only `config.json` differs). `harness/src/main.rs` sends an 88-byte stand-in `M88 { v: Vec<E40>, rest: [u64; 8] }` (`E40 { a: [u64; 4], arc: Arc<u64> }`) through a bounded `mpsc::channel(5000)` with `send().await` and `try_send`. The same source is built as three binaries (16, 8 and 4 codegen units). The stub crate `harness/stub` is carried over from the template and is not used by this source.

## Result

| Window | Bytes | Raw-equal | Relocation fields | Matched body |
| --- | ---: | ---: | ---: | --- |
| 0x581a2d0 | 533 | 511 | 7 | `_ZN5tokio4sync4mpsc4list11Tx$LT$T$GT$4push17h6b920b5769307bedE@hl_tmpsc_bin` |

Equal outside relocation fields; every field resolves (census.json):
  - kind 9 -> 0x6355830 (_rjem_malloc)
  - kind 9 -> 0x141e251 (_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error)
  - kind 2 -> 0x64b68e0 (anon.a9f6458b2515b097df90b245293a7cbf.8)
  - kind 9 -> 0x1681da0 (_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow)
  - kind 4 -> 0x57e2970 (_ZN4core3ptr38drop_in_place$LT$hl_tmpsc_bin..M88$GT$17h6e66c2b610d0d5f7E)
  - kind 4 -> 0x63f0a50 (_Unwind_Resume)
  - kind 9 -> 0x1680cab (_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup)

The compiled callee `drop_in_place::<M88>` is a stand-in for the #115 message drop 0x57e2970; that callee is not claimed. Two clean builds give identical `bodies.bin` and `bodies.json` ([offline.log](offline.log)). `verify.py`: 3 one-byte mutations rejected, caller set checked.

## Inferences and unknowns

- The node message type is 88 bytes with a `Vec` of 40-byte elements (Arc at +0x20) as its only owned field, at +0; the type itself is not identified, only the layout.
- `Rx::pop` 0x581aab0 (505 B) on the same part list is not matched by this harness (no 505-byte compiled body); not attempted further.
- Codegen-unit counts are a build device, not a claim about the node setting. Exception tables are not compared here.

## Reproduce

    make fde-index
    python3 research/work-items/RE-002-i11389-p20-tokio-mpsc-push88/build.py --build --match
    python3 research/work-items/RE-002-i11389-p20-tokio-mpsc-push88/verify.py
