# RE-002 #3929 — Arc slow drop at 0x16bc1a0 on #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `b7afab26968638c5f50e58fd5f8796fe725a398a`.

## Result for integration

Review as a **replacement** for foundation / rust-alloc
`node115-i3929-hse2-16bc1a0` in the wave 2 same-extent census.
Zero new extent bytes. The full 100-byte range [0x16bc1a0, 0x16bc204)
improves from 82 to 84 raw equal bytes and from 82/84 to 84/84 outside
object relocations. No registry or gate changed. The catalogue showed
differences at +30 and +77 outside relocations. No matching seed was needed.

The verifier reads the prior census and bodies.bin directly. Both size
immediates are 192 there and 224 on #115. A 176-byte Rust payload reproduces
the entire old object body. Changing just the payload to 208 bytes gives
the match on both normal and exceptional release. This isolates a layout
explanation without identifying the private type. The log contains the
complete raw bodies, hashes, difference offsets and object relocations.

## Native observations

* The index led to .eh_frame record 0x106f5dc. Decoding the zPLR CIE and
  signed relative addresses gives 100 bytes and LSDA 0x1908e8. All four
  conditional branches land on decoded instructions. The 12-byte LSDA
  matches the probe exactly. Its first call site covers +11 through +15
  with cleanup at +60, and the remaining range has no landing pad.
* In caller FDE 0x16b60b0 the decrements at 0x16b612b and 0x16b6170
  skip the call on nonzero. Both calls use slot 0x64e21a0 with RELATIVE
  addend 0x16bc1a0. The callee passes base+16 to 0x16bab30, whose first
  block includes another conditional reference decrement. The slow path
  tests base against -1 and decrements the word at base+8 on both exits.
* Only four disp32 fields are excluded, all with object addend -4.
  PLT32 +12 reaches the local payload helper on target. GOTPCREL +48
  (tail jump) and +88 (cleanup call) use slot 0x64df4a0 with RELATIVE
  addend 0x635de30. Both pass the base, 224 and zero. The destination
  checks size and flags, consistent with a sized free. PLT32 +96 reaches
  0x63f0a50, whose jump uses JUMP_SLOT 0x64ee178 for _Unwind_Resume.
  The verifier checks destinations independently of masking.

## Provenance and limits

The build-provenance .comment and /rustc/ offsets agree with the ELF and
vendor inventory stamp for rustc 1.95.0,
`59807616e1fa2540724bfbac14d7976d7e4a3860`. Neither inventory list
names an alloc or rust-alloc directory. The independent MIT probe
instantiates the installed Rust sysroot Arc (Rust MIT/Apache-2.0).
The log pins local liballoc hashes and compiler details. No Cargo graph
or third-party allocator is built. The compile-only allocator models
an sdallocx ABI and the local destruction helper delegates to an opaque
unwinding external. An exploratory inline-never Drop method gave a
101-byte body with indirect dispatch, so the probe uses a private helper.

The data support Arc strong/weak release with a 224-byte allocation.
They do not establish exact alignment, payload fields, allocator identity,
helper equivalence, original flags, lockfile or absence of local patches.
No vtable comparison, complete unwind-state comparison, linked-image
equivalence or runtime claim. No captured code executed.

## Evidence

Non-UI offline check on Boat Linux AMD64. Baseline `make doctor` and
`make verify` passed. From the checkout root run

```sh
P=research/work-items/RE-002-node115-dep-rust-alloc-arc-proof
mkdir -p work
python3 "$P/verify.py" >work/arc-replay.log
diff -u "$P/offline.log" work/arc-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier uses `rustc +1.95.0 --crate-type lib --crate-name probe -O --emit=obj`
for both inputs. It flips one bit at +77 and separately at +88 in copies
of the real target body. The second mutation survives masking and fails
the destination check. See [offline.log](offline.log) for both rejections.
