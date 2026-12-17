RE-015 / 3921: destructor of the boxed info-api request future 0x29efee0
=========================================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: the complete FDE 0x29efee0..0x29effbb matches outside its relocation fields. Newly
  registered. No progress gate is requested. The poll 0x297dfe0 of this future is not claimed here.

| FDE | Rebuilt symbol | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x29efee0..0x29effbb | drop_in_place of the mylib::Handler::bp future (harness/ in this packet) | 219 | 199 | 20 | 0 |

Numbers come from verify.py; offline.log holds the recorded run.

## Observed

- RE-015-alt-info-future-cleanup ties constructor 0x297ca50 (bp_s64d in the wave-3 harness) to the
  vtable 0x6443030. verify.py reads that vtable from the node: drop 0x29efee0, size 112, align 8,
  poll 0x297dfe0. The only direct call to 0x29efee0 is the allocation-failure cleanup at 0x297caf6.
- The rebuilt future has the same vtable size and alignment (112, 8), read from the linked harness
  binary. Relocations: four jemalloc dealloc GOT loads (slot 0x64df4a0) and _Unwind_Resume 0x63f0a50.
- Negative results (scratch builds, see offline.log for the committed comparison only): the wave-3
  harness glue for bp_s64d (argument S64Drop(String, [u64; 5]) with a no-op Drop) does not match:
  it calls the out-of-line Drop, drops the fields in the other order, folds the enum test to
  test/jle and calls Box::drop out of line in the cleanup.

## Inferred or unresolved

- What the destructor shows: the unresumed state owns, in drop order, a 24-byte String-carrying
  value with two extra niche values at +0x18 (tested against 0x8000000000000002) and then a String
  at +0; 16 further argument bytes and the 24 bytes of context and self borrow need no drop; state 3
  owns a Pin<Box<dyn Future>> at +0x58. The harness models this as Arg(Tri, String, [u64; 2]) with
  enum Tri { A, B, S(String) }. Tri may be another type with the same layout (for example an
  Option<Option<String>>). The names are stand-ins.
- Two build settings are part of the model: the future is defined in the library crate (so the
  Box<dyn> drop inlines into the cleanup), and codegen-units = 16 is set explicitly (so RawVec drop
  stays in another codegen unit and the enum test keeps the cmp/jl form, as in the reply-body packet).

## Reproduce

Requires rustc 1.95.0 on Linux x86-64, binutils nm and the locked crates of the harness
(tikv-jemallocator 0.6.0). No captured code is executed.

    (cd research/work-items/RE-015-node115-info-api-s64d-future-drop && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-s64d-future-drop/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_s64d_future_drop_115 -v
