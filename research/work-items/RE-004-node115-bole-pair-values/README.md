# RE-004 #3908 · Lending position values at 0x4215360

- Component ID: assets (#3908), task RE-004. The issue's open match list
  names 0x4215360 (667 B).
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: written on main 9ec5f3d02e. The
  probe is new MIT Rust. Its share conversion and token valuation follow
  the repository's earlier reconstructions cited below.
- Claim status: observation for bytes, FDE extent, CFI, the caller and
  relocation destinations. Names, types and the borrow and supply roles
  are inferences.
- Scope included and excluded: the one 667-byte FDE. The callees
  0x63efec0, 0x3bf61d0, 0x434f790 and 0x1680c10 and the caller FDE
  0x36931e0 are excluded.

## Evidence

Addresses are ELF VAs with exclusive ends. Text file offsets are the VA
minus 0x1000. FDE record 0xe8a7bc covers [0x4215360, 0x42155fb) with CIE
0xca6ed8 and no LSDA. A scan of every E8 call in .text finds one direct
caller, 0x3693489 in FDE 0x36931e0. None of the 28 other FDEs of 667
bytes equals this body outside RIP displacements and external rel32
operands.

Observed flow:

- RDI is the output. RSI points to five pointers, named here position,
  reserve, ledger, token and books. The caller fills them at
  0x3693447..0x3693479.
- Lane one multiplies position+0x8 by reserve+0x58 to 128 bits and calls
  the divider in slot 0x64dfaf8 (0x63efec0) with 10^14. It rebuilds the
  remainder and adds one when it is nonzero. A nonzero high word gives
  flag 1 and code 3. A zero factor with a nonzero result gives code 2.
- Lane two multiplies position+0x18 by reserve+0x78. A high word above
  10^14 - 1 gives flag 1 at +0x10. Otherwise it keeps the low quotient
  word. Byte +0x11 always receives 3.
- Each admitted amount is valued by the same inlined code. Token zero
  returns amount / 100. Otherwise slot 0x64e78d0 (0x3bf61d0) gets
  ledger, token and books, and null returns 0. Then slot 0x64e71b8
  (0x434f790) gets amount, token, that result, 0 and ledger+0x10. AL bit
  0 selects RDX, otherwise 0. Token one keeps it.
- Other tokens must be below the count at ledger+0x38, or slot 0x64df830
  (0x1680c10) panics with Location 0x64768d8, `l1/src/spot_meta.rs`
  119:33. A 0x158-byte row at ledger+0x30 whose name length is 4 and
  whose bytes equal the 4 bytes at 0x459f10, `HYPE`, keeps the value.
  Every other row takes min(value, 10^16).
- Flags and codes are stored at +0/+1 and +0x10/+0x11, values at +8 and
  +0x18.

[RE-001-i3914-l1-shared-ownership-paired-valuation](../RE-001-i3914-l1-shared-ownership-paired-valuation/README.md)
interprets this FDE by emulation and argues that code 2 is unreachable. The share
conversion is `shares_to_wei` of the reserve harness in
[RE-011-node115-reserve-read-0812-partial](../RE-011-node115-reserve-read-0812-partial/harness/bole/src/lib.rs).
The valuation is `token_ntl` of [RE-004-i3908-b6-user-totals](../RE-004-i3908-b6-user-totals/README.md),
inlined there in 0x54eeea0 and 0x54ef0b0. Neither packet registers this
window.

## Implementation and comparison

[probe.rs](probe.rs) defines `values(env: &Env)`. It calls the
`#[inline(always)]` `shares_to_wei` for the borrow lane with rounding up,
then the supply lane, mapping each through the `#[inline(always)]`
valuation. The valuation reads the token first and the two other
pointers after the zero test. The rate and amount calls are `extern
"Rust"` declarations. `HYPE` is a static in its own module, and the row
lookup is `get(token).unwrap()`.

[replay.sh](replay.sh) compiles with Rust 1.95.0 (LLVM 22.1.2):
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
--crate-type cdylib -Clto=thin -Csave-temps`. It builds twice and twice
more as controls. [verify.py](verify.py) compares the post-ThinLTO
object with #115 and checks:

- Both builds give the same bytes and relocations. [bodies.bin](bodies.bin)
  holds the 667 unplaced bytes.
- Instruction boundaries match. Ten four-byte RELA fields cover 40 bytes.
  The other 627 bytes are all equal and raw-equal.
- Every field resolves to its #115 destination. Six GOT fields go to the
  three slots above through R_X86_64_RELATIVE entries at FDE starts. The
  two `HYPE` fields read the same 4 bytes in the probe's read-only data
  and at 0x459f10. The Location matches its file, line and column, and
  the panic field uses slot 0x64df830. Each field has addend -4.
- All 5,016 single-bit edits outside the fields fail comparison.
- The CIE matches. The FDE has the same range, augmentation and CFA
  program. The probe pads it to 80 bytes, #115 to 76.
- Computing the supply lane first gives 658 bytes. One codegen unit
  gives 663 bytes with 8 fields: `HYPE` becomes an immediate operand,
  with no load from read-only data, so the static must sit in another
  unit.

[census.json](census.json) keeps the record, bindings, CFI and controls.
[offline.log](offline.log) is the replay output. No node code runs; the
Rust code is compiled, not executed.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.32, numpy and rustup toolchain 1.95.0 with rustfmt:

```sh
p=research/work-items/RE-004-node115-bole-pair-values
bash "$p/replay.sh" >work/bole-pair-values.log
cmp "$p/offline.log" work/bole-pair-values.log
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4215360 --stop-address=0x42155fb artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

One relocation-qualified assets window, `node115-re004-bole-pair-values-4215360`:
667 B, 627 B raw-equal, not raw-equal end to end. No gate change is
requested. The callee bodies, the error type beyond codes 2 and 3, the
caller and every name remain open. Next question: does the caller
0x36931e0 match with this function kept out of line?


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:119:33` in 0x4215360; the harness had that code in `probe.rs (inline mod spot_meta)`.
It is now `SpotMeta::token` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The module moved out of line unchanged except that the parameter is named i, which puts unwrap at column 33 without padding (rustfmt --check still passes); the filler lines are comments. The mutation pass copies l1/ next to its edited probe.rs. bodies.bin is byte-identical; census.json was rewritten with replay.sh --write and differs only in the ThinLTO .llvm.<n> suffix of one anonymous constant. offline.log also shows pyelftools 0.33 on this box (0.32 before).
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
