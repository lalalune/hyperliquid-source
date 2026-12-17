# RE-005 #3912 · Tagged ModifyAction in the signing writer

Component `action-wire`, Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `44021b4547a77789dbe78e88ca2501a922a83020`. Scope is one previously
unregistered FDE, ELF VA `0x3c25d80..0x3c25ff2`, in the lower partition.

## Evidence

Change types: non-ui

Proof of change: The signing dispatcher at `0x36b1600` advances the input by
eight bytes at `0x36b2734`, constructs the four strings Action, Modify, type,
modify and calls this function at `0x36b2799`. Its first comparison uses
the byte at +0x50 to select two or three fields. At +0 the ID tag selects a
16-byte value at +1 (tag 1) formatted into 34 bytes including the 0x prefix,
or an unsigned word at +8. The nested order starts at +0x18. The last field
is absent for false and emits the true marker for true. Named keys are oid,
order and a. The meaning of the optional flag beyond its encoding is open.

The Rust inference in [driver.rs](driver.rs) uses a separate module for
the untagged ID and reuses the repository Order and hex implementations.
The existing derived ID in the full Action build left 22 different bytes
around the client pointer calculation. A manual ID serializer in the
payload module left differences at +96 and +97 (the first mode check).
Separating the ID module resolved those two bytes. The Update enum limits
the experiment to the relevant serialization context. Its other arms and
the full Action entry are present for code generation and receive no credit.

Test results: [records.json](records.json) measures one complete 626-byte
linked Rust function, 565 raw equal, 562/562 equal outside 64 operand bytes,
zero raw-equal bodies, one normalized-only, zero unmatched. The function
has no LSDA. The FDE range, augmentation and CFI program match after the
two address fields. The CIE and global unwinding graph remain open.

Runtime logs: [offline.log](offline.log) includes both clean builds,
synthetic tests, static checks and controls. No captured code ran.

## Destination checks

[rebuilt.bin](rebuilt.bin) is the original linked function excerpt. No
operands are placed. The mask is exactly four bytes at each recorded
.rela.text offset. The verifier checks the instruction form in both
images, linked symbol and addend arithmetic, and these destinations.

* Four PC32 fields resolve to the exact struct name and three key strings.
* Eleven PLT32 calls use the linker symbols and disjoint compiler matches
  for ReserveRequestWeightAction at `0x3c22740` and Order at `0x3be35f0`.
  The former supplies the tagged struct, string and unsigned integer
  writers. The latter is the nested order destination itself and supplies
  the marker, grow and reserve calls. Each witness must agree over its
  complete non-relocation body and literal operands. The same compiled
  callee address is required at both uses, as is the same target address.
* One GOTPCREL hex call also occurs in the weight witness. Both GOT slots
  resolve by R_X86_64_RELATIVE, to the Rust hex function in the build
  and to the previously identified impl-serde formatter at `0x2eabb50`
  through `0x64e4d08` in #115. See the [vendor census](../RE-002-node115-vendor-census/README.md).

These checks establish destinations at the call boundary. Helper bodies
can differ, including the independent hex implementation and unsigned
writer. No separate credit for witnesses, transitive callees, data or other
copies. The component identity gate stays open. The next question is
whether the tagged twapOrder arm can inline its nested six-field writer
while preserving its separate details call.

## Offline reproduction

From the repository root on Linux x86-64 with Python 3.12 and Rust 1.95.0.
[build.sh](build.sh) uses the existing vendored
[manifest](../RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml)
and lock, rmp 0.8.14, rmp-serde 1.3.0 and tikv-jemallocator 0.6.0.
The two runs use separate empty Cargo homes and target directories.
The original unstripped runs matched the excerpt but had different
build IDs and debug metadata. Stripping debug information at link time
gave identical complete test harness ELFs here. The exact linked archive
and ELF hashes may be checkout or linker dependent.

```sh
d=research/work-items/RE-005-node115-wire-low-modify
out=$(mktemp -d work/modify.XXXXXX)
CARGO_BUILD_JOBS=10 bash "$d/build.sh" "$out"
python3 -B "$d/verify.py" --build "$out"
python3 -B -m unittest -v tests/test_action_wire_low_modify_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

The --write switch regenerates the excerpt and comparison only after
both builds agree. Without --build the verifier checks the committed
excerpt and target evidence only.
