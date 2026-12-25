# RE-008 / #3926 · Node #115 Clone for a four-variant enum of (u64, String or Option<String>) (0x5b5b5f0, 484 B)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run, and the harness binary is built but never run.

## Observations (verify.py and variants.py output in offline.log)

- 0x5b5b5f0..0x5b5b7d4 is one complete .eh_frame FDE (484 B) with one direct caller, 0x5b3ead0,
  inside FDE 0x5b3ea20..0x5b3fd42 (a large enum Clone), which also calls the registered consensus
  window 0x5b5c100 at 0x5b3fc9c. The FDE residual ledger attributes it to consensus by neighbour inference.
- The body switches through a four-entry jump table at 0x93e164 (16 bytes before the table of the
  registered sibling 0x5b5b7e0). Word 0 with the top bit set selects variant tag xor
  0x8000000000000000 (0, 1 or 2); any other first word is variant 3. Variant 0 clones a string at
  +8 (cap, ptr, len) and copies the word at +0x20; variants 1 and 2 do the same behind an
  Option niche test (0x8000000000000000 at +8 is None); variant 3 clones the string at +0 and
  copies the words at +0x18 and +0x20. Each string clone is a jemalloc _rjem_malloc of len bytes
  plus memcpy, with alloc::raw_vec::handle_error on allocation failure.
- The cargo harness (rustc 1.95.0, release, lto = thin, codegen-units = 1, overflow-checks)
  emits a 484-byte function with the same 444 non-relocation bytes. Two builds give the same
  body and relocations. Flipping any single bit fails unless it falls in one of the 10
  relocation fields (40 bytes).
- Every relocation field is decoded on both sides and must mean the same thing:
  - +51 lea of the jump table: the 4 #115 entries resolve to function offsets
    [64, 226, 134, 152], equal to the harness table entries;
  - +94, +186, +266, +317: GOT 0x64df480, RELATIVE to 0x6355830, registered as
    node115-native-w3-tls-0315 (tikv-jemalloc-sys _rjem_malloc); the harness calls _rjem_malloc;
  - +121, +213, +293, +344: GOT 0x64df508, GLOB_DAT memcpy on both sides;
  - +480: GOT 0x64df498, RELATIVE to 0x141e264, registered as node115-std-141e264
    (alloc::raw_vec::handle_error); the harness calls the same symbol.

## Result

1 new window (now action-wire, see Notes), 484 bytes, relocation-qualified (444/444 non-relocation bytes equal).
No target bytes are written into the archived body: bodies.bin is the harness body with the
ten relocation fields zeroed, and the section-relative jump-table addend is recorded as 0.
The overlap scan (tools/byte_window_overlaps.py) printed nothing after registration.

## Model and inferences (not proven by bytes)

- Source shape: enum X { A(u64, String), B(u64, Option<String>), C(u64, Option<String>),
  D(u64, u64, String) } with an arm-by-arm Clone as derive(Clone) expands it
  (harness/app/src/main.rs). The string fields could equally be Vec<u8>; the bytes do not
  distinguish them.
- The 8-byte Copy fields are declared before the string: declaring the string first gives a
  473-byte body. Their type is unknown: u64, i64, [u8; 8] and [u32; 2] give the same 484 bytes;
  f64 gives 514 bytes (variants.py).
- inline(never) on X::clone stands in for the #115 caller keeping it out of line.
- Owner correction (2026-12-23): the only caller, FDE 0x5b3ea20, is now registered as
  <Action as core::clone::Clone>::clone (action-wire, RE-005-i3912-action-clone). This window and
  0x5b5c100 are therefore registered to action-wire. The original consensus attribution came from the
  residual ledger's neighbour inference; no string in this function names the owning type.

## Reproduce

python3 -B research/work-items/RE-008-node115-string-option-enum-clone/verify.py
python3 -B research/work-items/RE-008-node115-string-option-enum-clone/variants.py
(both need cargo/rustc 1.95.0 and a C compiler; no crates are downloaded)
python3 -B -m unittest tests/test_consensus_string_option_enum_clone_115.py
