RE-015 / 3921: destructors of five boxed info-api request futures
=================================================================

- Component: info-api
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: five complete FDEs match outside their relocation fields. 0x29efee0 was registered by
  f86cf10346 (this packet, first version); the other four are newly registered. No progress gate
  is requested. The polls of these futures are not claimed here.

| FDE | Rebuilt future (drop_in_place of its async block, harness/ in this packet) | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x29e1380..0x29e139b | mylib::Inner::q_str | 27 | 23 | 4 | 0 |
| 0x29e1d20..0x29e1d3b | mylib::Inner::q_str_u64 | 27 | 23 | 4 | 0 |
| 0x29ee240..0x29ee28b | mylib::Inner::q | 75 | 67 | 8 | 0 |
| 0x29efbf0..0x29efc0b | mylib::Inner::q_str_a20 | 27 | 23 | 4 | 0 |
| 0x29efee0..0x29effbb | mylib::Handler::bp | 219 | 199 | 20 | 0 |

Total 375 B compared, 335 raw-equal, 40 relocation bytes. Numbers come from verify.py;
offline.log holds the recorded run.

## Observed

- Each destructor is the drop slot of node vtables (RELATIVE relocations in .rela.dyn). verify.py
  requires the exact list of vtables per destructor (slot, size, align, poll): 0x29e1380 six vtables
  of 56-byte futures, 0x29e1d20 one of 64 B, 0x29ee240 one of 96 B (poll 0x29799d0), 0x29efbf0 five
  of 80 B, 0x29efee0 one of 112 B (poll 0x297dfe0). All polls lie in registered info-api windows
  (offline.log lists them). The linked harness has exactly one vtable layout per rebuilt destructor,
  with the same size and alignment.
- RE-015-alt-info-future-cleanup ties constructor 0x297ca50 (bp_s64d in the wave-3 harness) to the
  vtable 0x6443030. The only direct call to any of the five is 0x297caf6 (to 0x29efee0, the
  constructor allocation-failure cleanup).
- Relocations: jemalloc dealloc GOT loads (slot 0x64df4a0) and _Unwind_Resume 0x63f0a50, one node
  address per rebuilt symbol.
- Negative result: the wave-3 harness glue for bp_s64d (argument S64Drop(String, [u64; 5]) with a
  no-op Drop) is 0x94 bytes and calls the out-of-line Drop and Box::drop (offline.log).

## Inferred or unresolved

- The destructors show only layouts. 0x29efee0: the unresumed state owns, in drop order, a 24-byte
  String-carrying value with two extra niche values at +0x18 (tested against 0x8000000000000002),
  then a String at +0; state 3 owns a Pin<Box<dyn Future>> at +0x58. 0x29ee240 drops the same
  argument when unresumed, state byte at +0x58. The other three drop one String at +0 when
  unresumed, with state bytes at +0x30, +0x38 and +0x48. The harness models the arguments as
  Arg(Tri, String, [u64; 2]) with enum Tri { A, B, S(String) }, String, (String, u64) and
  (String, [u8; 20]); other types with the same layout give the same code. Names are stand-ins.
- Several node vtables share one destructor (six for 0x29e1380); the futures have equal layouts and
  rustc merges identical functions, so one destructor body serves all of them.
- Build settings that are part of the model: the futures are defined in the library crate (so the
  Box<dyn> drop inlines into the cleanup of 0x29efee0), and codegen-units = 16 is set explicitly (so
  RawVec drop stays in another codegen unit and the enum test keeps the cmp/jl form).

## Reproduce

Requires rustc 1.95.0 on Linux x86-64, binutils nm and the locked crates of the harness
(tikv-jemallocator 0.6.0). No captured code is executed.

    (cd research/work-items/RE-015-node115-info-api-s64d-future-drop && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-s64d-future-drop/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_s64d_future_drop_115 -v
