# RE-001 · SetBole::clone copies whose unwind path calls drop_in_place::<RateCurve>

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

- Question: why are two copies of the derived SetBole::clone in #115 (0x2934390 and 0x5429dc0, 2,222 bytes each) 47 bytes longer than
  the six 2,175-byte copies that RE-001-node115-alt-vote-clones matches?
- Claim: both are equal, outside their relocation fields, to the SetBole::clone that the same crate produces when
  drop_in_place::<RateCurve> has two more users. Exception tables and switch tables are equal and every operand resolves
  consistently (the comparison of RE-001-node115-alt-vote-ordering). 2 windows, 4,444 bytes, 86 relocation fields.
  Registry: research/byte-windows/fp-action-wire.json, ids node115-setbole-clone-rate-drop-*. Neither extent was registered before.
- Status: matched outside relocations.

## What differs (observed)

SetBole::Reserve has y: Option<RateCurve> (RateCurve = four strings). In the 2,222-byte copies the clone keeps a flag
(cmp rax, r15; sete al; spilled to [rsp+0x20]) that says whether the cloned y is None. Its cleanup path tests the flag and, when y is Some,
calls the 90-byte drop at 0x29326a0 (four String deallocations; registered elsewhere as drop_in_place::<[String; 4]>, which has the same body).
The 2,175-byte copies call drop_in_place::<Option<RateCurve>> instead, with the RateCurve drop inlined into it.
In other words: in the codegen unit of the longer copies, drop_in_place::<RateCurve> was a separate function, so the small
drop_in_place::<Option<RateCurve>> wrapper was inlined into the clone cleanup.

## Source

The crate is RE-001-node115-alt-vote-clones (same Cargo.toml, Cargo.lock, rust-toolchain.toml, binary and the shared
RE-001-node115-alt-vote-ordering/src/action.rs). The only change is in src/lib.rs: generic call::consume::<RateCurve> and
call::consume_all::<RateCurve>, kept alive with black_box. They are a build device that gives drop_in_place::<RateCurve> more users;
they are not a claim about which node functions use RateCurve. With them the build has one SetBole::clone body, the 2,222-byte one.
Without them (the base packet) it has the 2,175-byte one. Both forms exist in #115, so they are kept in two packets.
Observed in scratch builds and not replayed here: non-generic RateCurve users in a separate module did not keep the drop out of line,
and SetBole::clone users in a separate module did not give the binary a second copy of the clone.

## Reproduce

From the packet directory: python3 rebuild.py --build DIR --write --discover compiles the crate (cargo rustc, release, codegen-units 16,
-Csave-temps, v0 symbols) and compares every function with every complete #115 FDE that no other packet registers;
python3 register.py writes the registry rows; python3 rebuild.py --build DIR (second clean build) raises if records.json or bodies.bin
would change; python3 rebuild.py replays the committed files. offline.log has the outputs. rebuild.py is the base packet's script.
