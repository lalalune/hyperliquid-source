# RE-012 #3911 · Write-sampling builder of the profiled lock (0x567bb70)

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends.
Static analysis and compilation only; neither the node nor the probe is run.

## Result

One complete .text FDE, 0x567bb70..0x567bc40 (208 B), newly registered in fp-transport.json:
175 bytes raw-equal, 168/168 bytes equal outside the 10 relocation fields of the compiled body.
The CFI and the 5 LSDA call-site ranges are equal. Every field resolves to the expected referent:
memcpy (twice), the profile conversion 0x4784750, the lock-state drop 0x5628d20, _rjem_sdallocx, the
lock-registry guard drop 0x15516f0, the profile drop glue 0x5620af0, the optional tracking drop
0x5643bf0, _Unwind_Resume and panic_in_cleanup. Two links in fresh directories give the same record.

## Observations

- 0x567bb70 copies 0x2a8 bytes from +0x158 of a 0xb28-byte lock to the stack, passes the copy to
  0x4784750 through GOT slot 0x64eb1c0 with an sret buffer, copies the result back to +0x158 and then
  moves the whole lock (0xb28 bytes) to its return slot. Only the write profile is copied, not the
  whole profile pair: the conversion is done in place on that field.
- The cleanup pad drops the remaining fields in this order: +0x6a8 (0x5628d20), the name buffer
  (+0x10 capacity, +0x18 pointer), +0x130 through slot 0x64e1088 (0x15516f0), +0x400 (0x5620af0) and
  +0x28 (0x5643bf0). That is the order of the whole-lock drop 0x5626340 without the moved field.
- RE-012-i3911-b-write-sampling identifies +0x158 as the write profile and 0x4784750 as its conversion.

## Source

- lock.rs is the lock of RE-012-i3911-lock-drop (field order and offsets asserted at compile time)
  with the two profiles of type boundary::Profile and the method
  without_write_sampling(mut self) -> Self { self.write = self.write.without_sampling(); self },
  which is src/net-utils ProfiledRwLock::without_write_sampling with Profiles::without_write_sampling
  inlined.
- profile.rs is appended to the boundary crate: a 0x2a8-byte profile stand-in whose conversion is out of
  line in that crate (so it is reached through a GOT slot) and whose drop glue has two parts, so
  drop_in_place::<Profile> stays a local function as 0x5620af0 is in the node.
- build.sh reuses the workspace, lockfile and profiles of RE-012-node115-rw-tracking-ctor and the guard of
  RE-012-i3911-lock-drop (rustc 1.95.0, ThinLTO, tikv-jemallocator 0.6.0).

## Inferences and limits

- The profile, state and guard types are stand-ins that model call boundaries and sizes only; their
  bodies are not compared and are not credited. The real lock type and T are not reconstructed.
- Negative control (profile-opaque.rs): with a profile that has only an opaque Drop impl, the drop at +0x400
  becomes a GOT call and the builder is 209 bytes; compare.py rejects it. It also rejects every
  single-bit change of the 208 target bytes and short, long and shifted bodies.
- A scratch build of src/net-utils itself with T = () (not logged) gives 238 bytes: the lock is 0x618
  bytes there and the whole 0x558-byte profile pair is copied. That build also needed its serde_json
  patch moved to 1.0.152; the RE-012-i3911-b-write-sampling harness no longer resolves on main.
- Unwind records are checked only as far as compare.py does (CFI and LSDA call sites). No gate changes.

## Reproduce

    bash build.sh DIR1; bash build.sh DIR2      fresh directories
    python3 -B compare.py DIR1 DIR2             compare both links (--write, --register)
    python3 -B compare.py                       replay records.json and the controls without building

offline.log holds the output of these commands.
