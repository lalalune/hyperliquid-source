# RE-008 #3926 · What layout gives the 201-byte future drops 0x2ac2bf0 and 0x2ca66b0?

- Component ID: consensus (caller attribution below; shared with node-runtime callers)
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main 0225b4087a
- Claim status: observation (bytes, relocations, FDE/LSDA, callers); inference
  (the upvar layout; every type is a layout stand-in)
- Scope included and excluded: two complete .text FDEs, 0x2ac2bf0..0x2ac2cb9
  and 0x2ca66b0..0x2ca6779 (201 B each), with their relocation destinations,
  CFI and LSDA. Excluded: the awaitee drops 0x2ac2050 / 0x2ca5a00, the Arc
  drop_slow bodies, the callers, and the source names and types.

ELF virtual addresses, exclusive ends. Two new relocation-qualified windows;
no milestone change. Issue #3926 lists these twins under "remaining small
drops"; RE-002-node115-rust-core-async-drops and the consensus-b notes
parked them because the state and drop-flag offsets and the capacity check
differed.

## Evidence

Both bodies are identical outside rel32 fields. They read the coroutine state
at `+0x1102`:

* State 0 (unresumed) drops a capacity-niched `Vec` of 4-byte elements at
  +0x00: `mov rax, cap; neg rax; jo; jae`, which skips both 0 and
  `isize::MIN`, then `sdallocx(ptr, cap << 2, 0)` through GOT 0x64df4a0.
  Then it drops two Arcs: +0x18 through GOT 0x64e7250 → 0x5a8cdb0 and
  +0x20 (a tail call) through GOT 0x64e7220 → 0x5a8eef0. If the first
  drop_slow unwinds, a landing pad releases +0x20 and resumes. An unwind
  inside that pad reaches panic_in_cleanup through GOT 0x64df4c0.
* State 3 calls the awaitee drop directly with `rdi = self+0x40`: 0x2ac2050
  in one copy and 0x2ca5a00 in the other. It then clears three drop flags:
  `mov word [+0x1105], 0` and `mov byte [+0x1107], 0`. A landing pad clears
  the same flags and resumes.

Callers (direct `call`, from a scan of all of .text):

* 0x2ac2bf0: 8 sites in 6 FDEs. Two of them (0x2af07a5 and 0x2af3cf8) are in
  0x2af0660, whose LEAs address `node/src/consensus/server.rs` and
  `node/src/startup.rs` Locations.
* 0x2ca66b0: 6 sites in 5 FDEs, including 0x2cbc520 and 0x2cbf508 in
  0x2cbbbe0 (same two files).
* The other callers are 0x2aeaef0 and 0x2cb6500 (hl_node.rs and node.rs,
  node-runtime leads in #3926) and small FDEs without Locations.

The consensus attribution therefore rests on the consensus-b rule (at least
one direct caller in an FDE that references consensus/*.rs). It is not
exclusive.

## Implementation and comparison

[probe.rs](probe.rs) and [up.rs](up.rs) are independent MIT code. The probe is:

```rust
async fn y(v: Option<Vec<u32>>, a: Arc<W>, b: Arc<W2>, c: [u64; 3], d: u16, e: u8, f: u8)
```

* `W` and `W2` live in an upstream rlib, so drop_slow is called through the
  GOT and can unwind (`Box<dyn Any>` payloads).
* The awaited future wraps a 4,288-byte (`0x10c0`) value. Its `#[inline(never)]`
  Drop may panic and takes its pointer.
* Rustc places the 1-byte upvars after the tag. With the u16 upvar first,
  the order is u16 at +0x1100, the tag at +0x1102, `e` and `f` at
  +0x1103/+0x1104, and the three drop flags at +0x1105..+0x1107.

[build.sh](build.sh) uses rustc 1.95.0 with these flags: O3, overflow checks,
PIE, 16 codegen units, ThinLTO and saved temps. tikv-jemallocator comes from
the locked offline graph of RE-008-node115-consensus-links-drop-bytes.
Nothing built is executed.

Results, from [offline.log](offline.log) (two complete builds with identical
extraction):

* The STT_FUNC `drop_in_place<probe::y::{{closure}}>` is 201 B, the extent of
  both target FDEs.
* For each window, 169/169 bytes outside 8 four-byte RELA fields are equal
  (PC32/PLT32 and GOTPCREL, addend -4). Placing the target destinations
  reproduces all 201 bytes.
* The fields bind by name:
  * `_rjem_sdallocx`, `panic_in_cleanup` and `_Unwind_Resume` (PLT 0x63f0a50).
  * The two drop_slow symbols go to the two distinct GOT slots, the same way
    in both windows.
  * The section-relative call goes to each window's own awaitee drop FDE.
* The CIE, all CFI and the 36-byte LSDA (call-site table) are equal for both
  FDEs.
* Truncation, extension and all 201 single low-bit flips fail, per window.
* Controls in the same run:
  * `vec` (plain `Vec<u32>`): 196 B, a different capacity test.
  * `nou16` (no u16 upvar): the state moves to +0x1100.

[bodies.bin](bodies.bin) is the unmodified object section. [census.json](census.json)
holds both records, the relocation rows and the LSDA. [verify.py](verify.py)
re-checks the placement, GOT slots, state and flag stores, and the
server.rs callers from the pinned binary without building.

## Results and limitations

New windows `node115-re008-startup-future-drop-2ac2bf0` and
`node115-re008-startup-future-drop-2ca66b0`, 402 B in total. No helper,
awaitee drop, drop_slow or caller receives credit. No gate is requested, and
consensus `identity` stays false.

* The types are stand-ins chosen for layout. The 24 bytes at +0x28 and the
  u16/u8 upvars are not dropped, so the bytes do not constrain their real
  types or names. The `Option<Vec<u32>>` niche test fits any
  capacity-niched 4-byte-element Vec, for example `Option<Vec<Ipv4Addr>>`.
* Ownership is shared with node-runtime callers. If the owner table later
  assigns the startup future to node-runtime, these rows move with it.

Next question: which async fn in node/src/startup.rs builds this future? Its
awaitee drop 0x2ac2050 is also called from 0x2af45f0.

## Reproduce

Linux x86-64, Python 3.12 with pyelftools and Capstone, Rust 1.95.0, from the
repository root.

```sh
p=research/work-items/RE-008-node115-consensus-startup-future-drop-bytes
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
bash "$p/build.sh" >work/startup-future-drop.log
cmp "$p/offline.log" work/startup-future-drop.log
```
