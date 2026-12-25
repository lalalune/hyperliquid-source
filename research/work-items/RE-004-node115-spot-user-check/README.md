# RE-004 #3908 · Spot order user and size-limit check at 0x5af1960, 0x5af1ba0 and 0x22e7f80

- Component ID: assets (#3908), task RE-004.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: written on main 9ec5f3d02e. The
  probe is new MIT Rust; no upstream source is used.
- Claim status: observation for bytes, FDE extents, CFI, callers and
  relocation destinations. Every name, type and role is an inference.
- Scope included and excluded: the three 566-byte FDE bodies. The
  callees and callers are outside this packet; the four GOT callees,
  the deque search pair and the map lookup pair keep their own
  windows or stay open.

## Evidence

Addresses are ELF VAs with exclusive ends. Text file offsets are the VA
minus 0x1000. The issue's open item named the pair 0x5af1960 and
0x5af1ba0. A scan of every E8 call in .text gives two direct callers
per body, and 0x22e7f80 is a third copy.

| Window | FDE record | Direct callers (enclosing FDE) | State map |
| --- | --- | --- | --- |
| 0x5af1960..0x5af1b96 | 0xfcc3e4 | 0x517b12a (0x517af50), 0x57ca616 (0x57ca550) | +0xa18 |
| 0x5af1ba0..0x5af1dd6 | 0xfcc434 | 0x517c21a (0x517c040), 0x57cab06 (0x57caa40) | +0x1588 |
| 0x22e7f80..0x22e81b6 | 0xcfa598 | 0x22e5d56 (0x22e5c90), 0x289517a (0x2894fa0) | +0xa18 |

All three FDEs use CIE 0xca6ed8, have no LSDA and carry 80 bytes with
the same CFI instructions. Observed flow, with offsets from 0x5af1960:

- RDI is the output: a u16 tag at +0 and a byte at +2. RSI is the
  context, RDX points to a 20-byte user, RCX is the spot index, R8 the
  size and R9B a flag. The state is the stack argument at [rsp+0x80].
- Size zero stores 0x62. Then 0x5af198d calls slot 0x64e4ec0, which an
  R_X86_64_RELATIVE entry resolves to 0x3c11a70, with the context and
  the spot. A nonzero byte stores 0x75. A set flag stores 0x103.
- The user test reads the state map word at +0xa18. `xor eax,eax; cmp
  rax,[rdi+0xa18]; jno` overflows only for 2^63, which selects an inline
  B-tree walk. The root is at +0xa20 and the height at +0xa28. Each
  node holds 20-byte keys at +0x7f0, compared with memcmp through the
  GLOB_DAT slot 0x64dfb50, a u16 length at +0x8ce and edges at +0x8d0.
  Otherwise 0x5af1aa4 calls 0x57f8ff0 with the map and a stack copy of
  the user, and RAX zero means a hit. A hit stores 0x1d.
- The token is word 0 of row `spot` in the 32-byte rows at context
  +0x18, with length at +0x20. An index past the length calls
  panic_bounds_check through slot 0x64df620 (0x1680cbf) with Location
  0x64bc590, `l1/src/spot_meta.rs` 590:25.
- Slot 0x64e4ec8 (0x3c07600) gets context+0x58 and the token. One
  stores 0x195. Another nonzero value stores 0x193 and byte 7 at +2
  only when the byte at context+0x228 is exactly one.
- Slot 0x64e4ed0 (0x3c09af0) gets the same arguments. Nonzero stores
  0x192.
- 0x5af1b31 calls 0x4dc0590 with context+0x510 and a pointer to the
  token. Null stores 0x6a. Otherwise slot 0x64e4ed8 (0x3c4b1a0) gets
  context+0x10, the token and the size. RAX other than one, or RDX above
  the found word shifted right once, stores 0x6b. Equality passes, and
  success stores 0x1a2.

Byte comparison of the #115 bodies: 0x5af1960 and 0x5af1ba0 differ
outside RIP displacements and rel32 operands only in the four state
displacements, 0xa18, 0xa20, 0xa28 and `add rdi,0xa18` against 0x1588,
0x1590, 0x1598 and 0x1588. 0x22e7f80 differs from 0x5af1960 only in
relocation fields. Its search 0x24cd450 and map lookup 0x2db0710 equal
0x57f8ff0 (477 B) and 0x4dc0590 (234 B) outside RIP displacements and
external rel32 operands, and its Location 0x642d210 holds the same file,
line and column.

The same flow is interpreted by emulation in the RE-010
order-group-admission packets [spot-users](../RE-010-node115-order-group-admission/spot-users/README.md),
[spot-policy](../RE-010-node115-order-group-admission/spot-policy/README.md),
[spot-backlink](../RE-010-node115-order-group-admission/spot-backlink/README.md)
and [spot-limits](../RE-010-node115-order-group-admission/spot-limits/README.md).
Their roles are blocked market, blocked user, token class, blocked token
and base-token capacity. They register no window for these bodies.

## Implementation and comparison

[probe.rs](probe.rs) is one generic `check<S: Users>` inlined into
`check_a` (state map at +0xa18) and `check_b` (+0x1588). The four
domain calls are `extern "Rust"` declarations. The deque search and map
lookup are `#[inline(never)]` functions. The user test is a separate
module function that ThinLTO inlines. The error type models the
observed u16 tags and the Ok niche 0x1a2. Its other variants model size
only.

[replay.sh](replay.sh) compiles with Rust 1.95.0 (LLVM 22.1.2):
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
--crate-type cdylib -Clto=thin -Csave-temps`. It builds twice and once
with a changed source. [verify.py](verify.py) reads the post-ThinLTO
objects, compares them with #115 and checks:

- Both builds give the same bytes and relocations. [bodies.bin](bodies.bin)
  holds `check_a` then `check_b`, unplaced.
- Each window has 566 bytes, the same instruction boundaries and nine
  four-byte RELA fields. The 530 bytes outside them are all equal;
  537, 537 and 532 bytes are raw-equal.
- Every field resolves to its #115 destination. The checks cover five
  GOT slots and their R_X86_64_RELATIVE targets, each at an FDE start,
  the memcmp GLOB_DAT slot, the two direct callees of each copy and the
  Location's string, line and column. GOT and call fields have addend
  -4.
- All 12,720 single-bit edits outside the fields fail comparison.
- The CIE matches. The FDE matches except its CIE and code pointers.
- Declaring `token` after the user test, a source-order control, leaves
  12 bytes outside the fields different.

[census.json](census.json) keeps the records, bindings, callee copies,
CFI and control. [offline.log](offline.log) is the replay output. No
node code runs; the Rust code is compiled, not executed.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.32 and rustup toolchain 1.95.0 with rustfmt:

```sh
p=research/work-items/RE-004-node115-spot-user-check
bash "$p/replay.sh" >work/spot-user-check.log
cmp "$p/offline.log" work/spot-user-check.log
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5af1960 --stop-address=0x5af1b96 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

Three relocation-qualified assets windows, 1,698 B, 1,606 B raw-equal
and none raw-equal end to end. Window ids are
`node115-re004-spot-user-check-{5af1960,5af1ba0,22e7f80}`. No gate change
is requested. The callee bodies, the full error enum, the context and
state layouts beyond the read offsets, and every name remain open.
Names and the halved capacity are inferred from use. Next question:
which source copy produced the third body's callers 0x22e5c90 and
0x2894fa0, which also reach the spot minimum 0x22f0470?


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x22e7f80, 0x5af1960 and 0x5af1ba0; the harness had that code in `probe.rs`.
It is now `SpotMeta::base_token` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
replay.sh also remaps the local rust-src to /rustc/COMMIT. bodies.bin and census.json are unchanged (verify.py checks them unchanged).
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
