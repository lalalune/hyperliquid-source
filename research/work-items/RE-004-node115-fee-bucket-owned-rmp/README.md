RE-004 (#3913): UserFeeBucket rmp-serde Serialize into an owned Vec<u8> (3 windows, 3,762 B relocation-qualified)
==============================================================================================================

Status: matches outside relocation fields for three new #115 windows. No gate flip.

Observations (offline.log)
- 0x549a720, 0x28b8f50 and 0x3c1e650 are complete .text FDEs of 1,254 B with the same bytes outside relocation
  fields. The function counts the non-zero ones of six u64 fields, writes a map or array header, then for each
  non-zero field a one-byte key (inline immediates V, U, C, r, F, T) and the value through write_uint.
- harness/ is the harness of RE-004-node115-fee-owned-vec-rmp-2 plus vip::UserFeeBucket and three calls in main.
  rustc 1.95.0 ThinLTO builds the 1,254 B body; two clean builds give the same bytes.
- The call destinations of each window are pinned in verify.py UNITS. Every one-bit change is rejected.
- Negative control: a borrowed &mut Vec<u8> writer gives only the 677 B body.

Not claimed / unknowns
- One compiled body is compared with three copies that call different helper copies. The destinations were read
  from #115, so this is not linked-image evidence.
- Callees are not credited. The rebuilt write_uint is 926 B, the #115 ones are 901 B.
- The name UserFeeBucket comes from RE-004-i3913-fees-rmp-serializers-wave1 (the 677 B borrowed-writer bodies);
  the field meanings and the crates that own the copies are not recovered.

Reproduce: python3 verify.py (replay); python3 verify.py --build (rebuild + negative control; needs the crates of
harness/Cargo.lock in the cargo cache). Windows: research/byte-windows/fees-p01.json. New code is MIT.
