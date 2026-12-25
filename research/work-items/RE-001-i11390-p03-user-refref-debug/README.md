# RE-001 #11390 p03 · Debug formatter of the 20-byte User newtype through two references (two copies)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change.

## Result

Two 74-byte functions on the rust-core-p03 list equal one compiled body outside its three relocation fields
(packet.py --verify, [offline.log](offline.log)):

| Address | Bytes | Raw-equal | Component |
| --- | ---: | ---: | --- |
| 0x24a77e0..0x24a782a | 74 | 62 | consensus |
| 0x53d4e60..0x53d4eaa | 74 | 62 | staking |

Source ([harness/src/main.rs](harness/src/main.rs)): `fn fmt_refref_user(v: &&&User, f) { let a = v.0; write!(f, "User({a})") }`,
with `User(Addr)` and `Addr` a 20-byte Copy type whose Display lives in another crate. The fields resolve as:
format template 0x438f6b data equal (`"User("`, one argument, `")"`); `core::fmt::write` through its GOT slot, function
equal; the address Display through GOT slot 0x64e0ae0 to 0x150d0c0, which is a stand-in here (25 bytes rebuilt, 51 in the
target; that window is already registered by RE-008-node115-consensus-referenced-helpers). Not registered by this packet: both extents were
registered meanwhile by RE-001-i3929-user-format-argument, so `plan.json` marks them `registered_elsewhere` (evidence only). Neither extent was registered
before (`packet.py --register` asserts it; `overlaps.py` reports 0 overlaps).

## Observations in #115 (observe.py)

- 0x24a77e0 is in data slot 0x6433278 and 0x53d4e60 in data slot 0x64a1728 (vtable `fmt` entries); neither has a rel32
  call or jump site.
- The same template is loaded by four already registered 71/68-byte formatters (0x24a64c0, 0x4228a70, 0x4301aa0,
  0x53d4e10, registered as differing-callee copies of the RE-008 `Broadcaster/CValidator/CSigner/Validator` formatters).
  Those take one reference less; these two load the pointer twice (`mov rax,[rdi]; mov rax,[rax]`).

## Inference and unknowns

- In the node this is most likely `<&&User as Debug>::fmt` (or `<&T as Debug>` with `T = &User`) with the hand-written
  `User` Debug inlined. Written as a `<&T as Debug>` call, rustc 1.95.0 hoists the two Formatter loads above the copy,
  which the target does not; the direct form above gives the target order. The exact source form is not known.
- Components follow the neighbouring registered User formatters: 0x24a77e0 sits with consensus code (0x24a64c0 is a
  consensus window), 0x53d4e60 next to the staking User formatter 0x53d4e10. Which crate defines `User` is not
  established here.

## Harness

`harness/` is a binary crate with no registry dependencies (thin LTO, 16 codegen units, rustc 1.95.0). `Addr` is in the
path crate `harness/uaddr`: with `Addr` in the same crate the Display pointer is a `lea`, while the target loads it from the
GOT. `User as Debug` calls the formatter through a black-boxed function pointer, which keeps its signature; called
directly, ThinLTO promoted the arguments and the body shrank to 70 bytes.

## Reproduce

```
p=research/work-items/RE-001-i11390-p03-user-refref-debug
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/packet.py --packet $p --verify
sh $p/rebuild.sh NEW_DIRECTORY      (needs rustc 1.95.0; builds offline and verifies)
python3 -B $p/observe.py
```
