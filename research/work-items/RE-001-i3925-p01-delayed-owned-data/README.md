# RE-001-i3925-p01-delayed-owned-data: owned-Vec data field writer 0x4e0c590 (Delayed)

Result: the #115 function 0x4e0c590..0x4e0c7be (558 B, complete FDE) is compiled from harness/ and is equal to the
target outside the relocation fields (0 non-relocation differences, 535/558 raw-equal). Registered under
action-dispatch with dependency vendored-crates, like its borrowed-writer twin 0x4e0c110 and the id writer 0x4e0f640.

## Observations (from #115, see offline.log)
- Single caller 0x4d8f3d4 inside 0x4d8ead0, the owned-buffer (Serializer<Vec<u8>>) success serializer of an
  adjacently tagged enum; the tag for this arm is delayed (see RE-001-node115-state-reply-fields).
- The body writes fixstr data (named flag at serializer +0x1b), a 2-entry map or array header, delayedUntil from
  +0x10 through rmp write_uint 0x57cfd20, then calls the id field writer 0x4e0f640 with the words at +0 and +8.

## Reconstruction
harness/ is the MIT probe of RE-001-node115-state-reply-fields (Delayed with an inline(never) emit_id helper, Id
{height, tx_index}) plus one function, delayed_owned, the owned-Vec counterpart of its borrowed delayed writer.
- Build device: delayed_owned stands for the out-of-line serialize_field instance; it takes the struct compound
  by mutable reference (s: &mut OwnedFields). With the compound by value (as the borrowed probe does) the body is
  also 558 B but the &mut-noalias pointer lets LLVM forward the buffer pointer, so two loads move and relocation
  offsets shift (control in offline.log). With the reference, ArgPromotion passes the serializer pointer
  without noalias, as in #115.
- The emit_id instance this build produces for the owned writer is function-equal to the registered 0x4e0f640.
- write_uint differs (926 B here, 901 B in #115); it is a callee, not part of this window.

## Reproduce
    sh research/work-items/RE-001-i3925-p01-delayed-owned-data/rebuild.sh <empty target dir>
rustc 1.95.0, ThinLTO, 16 codegen units, opt-level 3, overflow checks, CARGO_INCREMENTAL=0, --offline --locked,
vendored crates as in the probe Cargo.toml. packet.py --verify rechecks the saved body, relocation destinations and
one-bit controls against #115 without a build.
