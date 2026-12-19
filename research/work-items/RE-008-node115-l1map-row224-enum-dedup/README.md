# RE-008: does a rustc 1.95.0 `Vec::dedup_by` over 224-byte two-layout rows reproduce node #115's 0x3d9a220 and 0x5b2c380?

- Component ID: `staking` (issue #3928). Both functions are on the staking function inventory's private-callee
  list ([RE-008-i3928-staking-function-inventory-115](../RE-008-i3928-staking-function-inventory-115/README.md),
  set C, rows `0x3d9a220` and `0x5b2c380`) and on the uncovered-callee list of
  [RE-008-node115-staking-window-destinations](../RE-008-node115-staking-window-destinations/README.md).
  Registered with `dependency: rust-alloc` (alloc's `Vec::dedup_by`); the component is the research allocation.
- Target: node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only; the ELF and the harness are
  never executed.
- Base commit: main `9ec5f3d02e`.
- Claim status: bytes, FDE extents, call sites and relocation destinations are observations; the row type is a
  layout-equivalent representative (inference), not the original type.
- Scope: the two complete FDEs `[0x3d9a220, 0x3d9a6f7)` and `[0x5b2c380, 0x5b2c857)`, 1,239 B each. Excluded:
  the callers, the row type's real name and non-heap fields, and CFI (neither FDE has an LSDA; CFI is not compared).

## Result

Both FDEs equal one rustc 1.95.0 body outside 7 relocation fields: 1,211 of 1,211 non-relocation bytes each,
2,478 B in 2 windows, 1 distinct body. Every relocation destination is decoded from #115: six
`_rjem_sdallocx` fields reach GOT slot `0x64df4a0` (`R_X86_64_RELATIVE` to `0x635de30`) and one `memcpy` field
reaches slot `0x64df508` (`GLOB_DAT memcpy`), at the same offsets in both copies (`records.json`).

## Evidence (observations from #115)

- `0x3d9a220` and `0x5b2c380` are byte-identical except for their GOT displacements; both are complete
  `.eh_frame` FDEs without LSDA. Direct callers: `0x3bcc1e6` and `0x3bcc346` (from the 346-B `L1Map::from_iter`
  windows `0x3bcc180`, `0x3bcc2e0`) and `0x4d54db6`, `0x4d55286` (from their exact copies `0x4d54d50`,
  `0x4d55220`). `verify.py` checks each call site.
- The function is std's `Vec::dedup_by` with the keep-last closure of
  [batch 25](../RE-008-node115-staking-identity-batch-25/README.md)'s `L1Map::from_iter`: element stride `0xe0`,
  key compared as one qword at +0, payload swapped over `0xd8` bytes (13 `movups` pairs and one qword), surviving
  rows moved with `memcpy(.., .., 0xe0)` through a hoisted GOT pointer.
- The removed row's drop is inlined twice. It compares the dword at row+8 with 2. Equal: free a `Vec<u64>`
  (capacity row+0x40, pointer row+0x48, `cap * 8` bytes) and an `Option<Vec<[u8; 32]>>` (capacity row+0x68, None
  niche `0x8000000000000000`, pointer row+0x70, `cap * 32` bytes). Any other value: the same two fields at
  row+0x38 and row+0x60. Both paths share the second free through an offset register (`mov eax, 0x68 / 0x60`).
- Callers of the callers: `0x3bcc180` and `0x3bcc2e0` are called only from `0x3877314` and `0x3877454`, inside
  the orderbook book-user converters `0x3877250` and `0x3877390`
  ([RE-001-node115-residual-book-return](../RE-001-node115-residual-book-return/README.md), registered orderbook).
  `0x4d54d50` and `0x4d55220` are called only from `0x58c26d9` and `0x58c2529`, inside the unregistered 431-B
  functions `0x58c25f0` and `0x58c2440`. No staking function reaches these two bodies except through the
  batch-25 `from_iter` windows. The scan sees direct `E8`/`E9` calls only.

## Implementation and comparison

`harness/` is [RE-008-node115-l1map-row208-dedup](../RE-008-node115-l1map-row208-dedup/README.md)'s harness
(cargo, rustc 1.95.0, release, opt-level 3, overflow checks, codegen-units 8, thin LTO, tikv-jemallocator 0.6.0
from the repository's vendored copy, `--offline --locked`) with a new `src/lib.rs` and package name.
`verify.py` is that packet's verifier, byte-identical; it reads `targets.json`.

The representative value is `#[repr(u32)] enum Row216 { C(Shifted) = 2, A(Plain) = 0 }` with two `#[repr(C)]`
208-byte payloads at value+8: `Plain` has its `Vec<u64>` at +0x28 and `Option<Vec<[u8; 32]>>` at +0x50,
`Shifted` at +0x30 and +0x58. Compile-time assertions pin the value at 216 B and the row at 0xe0 B. No inline
threshold or other extra flag is needed (`-C llvm-args=-inline-threshold` 300, 310, 325, 350 and 500 give the
same body; only the default build is committed).

Representatives tried on the way, all rejected by size or bytes (raw notes, not in the controls):

| Value type | `dedup_by` |
|---|---|
| u32-niche enum (inner two-variant enum, tag-2 variant after the tag) | 914 B, drop not inlined; 1,190 B at threshold 325, dead `test eax, eax` and other register allocation |
| `#[repr(u32)]` three variants, tags 0 and 1 share the first layout | 914 B; 1,192 to 1,235 B at threshold 325, three-way switch |
| `#[repr(u32)] { A(Plain) = 0, C(Shifted) = 2 }` (Plain first) | `cmp dword, 0` instead of `cmp dword, 2` |
| `#[repr(u32)] { A(Plain) = 1 or 3, C(Shifted) = 2 }` (Plain first) | 1,239 B, 18 non-relocation bytes differ |
| `#[repr(u32)] { C(Shifted) = 2, A(Plain) = 1 }` | the committed body: the binary does not fix the other discriminant |

`verify.py --controls` rebuilds with each source change in `targets.json` and requires both windows to stop
matching; `offline.log` has the run. A first control set also changed the Plain discriminant from 0 to 1; that
build still matched both windows, so it is recorded above as a free parameter and is not a control.

| Control | Change |
|---|---|
| Plain-layout variant declared first | `cmp` against 0 |
| tag-2 payload with its `Vec<u64>` 8 bytes earlier | drop offsets |
| plain `Vec` instead of `Option<Vec>` in both payloads | no None check |
| dedup keeps the first row (no swap) | no payload swap |

`verify.py` without arguments also flips one byte in every `n/97` stride of each body and requires the
relocation-qualified comparison to fail exactly outside the masked fields.

## Reproduce

```sh
p=research/work-items/RE-008-node115-l1map-row224-enum-dedup
python3 -B $p/verify.py              # committed bodies, comparison, destinations, call sites
python3 -B $p/verify.py --build      # rebuild the harness, require the same bodies
python3 -B $p/verify.py --controls   # five source mutations, each loses both windows
(cd $p && sha256sum -c MANIFEST.sha256)
```

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), cargo, a C compiler for jemalloc-sys and Python 3.12.3
with the repository's `tools/byte_progress.py`, `tools/fde_extents.py` and `tools/elf_index.py` (standard library
only). Builds go to a temporary directory
under `work/`. `bodies.bin` holds the harness body with relocation fields zeroed; no #115 byte is copied into it.

## Limitations and next step

- The value type, its variant names, the discriminant of the non-2 variant (0 and 1 give the same body) and all
  non-heap fields are a representative. The binary fixes only the stride, the swap size, the dword tag test against 2 and the two
  heap-field layouts. Declaring the tag-2 variant first is what makes rustc emit `cmp dword [row+8], 2`.
- CFI is not compared. Neither FDE has an LSDA.
- Allocation: both functions are reached only through the batch-25 `from_iter` windows, whose callers are
  orderbook code. They count for staking only because those windows are registered under staking; the
  inventory packet should be rerun (`inventory.py --write`) after this registration.
- Next: the same harness with the iterator of `0x3877250` (an owning `L1Map` iterator, 72 B) should give the
  1,643-B collectors `0x3dbedf0` and `0x3db33f0` (and their copies `0x5b7ece0`, `0x5b931c0`), the remaining
  private callees of these `from_iter` windows.
