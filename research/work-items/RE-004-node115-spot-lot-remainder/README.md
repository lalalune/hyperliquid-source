# RE-004 #3908 · Spot base lots at 0x38bdbe0

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 669267a1a0. Static only. Can the base balance lookup and
the quotient, remainder and saturation paths match in one Rust build?

## Evidence

ELF VA range [0x38bdbe0, 0x38bddee), FDE 0xe33568, .text file offset
0x38bcbe0. The RELATIVE relocation at 0x64e80b0 points here. A scan
of .text for FF 15 and FF 25 references to that slot, decoded from the
containing FDE starts, finds calls at 0x2d1db32, 0x51859bd and 0x518695d.
The last two are cross-references only. At 0x2d1db38 the caller starts
reading the count, low tag byte and payload from stack slots +0xb0,
+0xb8 and +0xc0. The payload is unspecified when the tag is zero.

- The index in RDX is compared to state+32 at entry. An invalid index
  reaches the bounds Location 0x646e470, l1/src/spot_meta.rs 590:25.
  The first word of a 32-byte pair row supplies the base token.
- The call at 0x38bdc2b looks up the all-FF user in state+0x370 through
  0x4716cc0. Even a hit reads the lazy default's Once flag. The selected
  state uses the tree on signed negation overflow and the deque otherwise.
  The deque search at 0x38bdcd9 calls 0x45584b0. Misses supply zero.
  A hit reads the first qword of the 24-byte value at 0x38bdd12.
- The call at 0x38bdd23 passes that word, the token and state+16 through
  0x64e4ef0 to 0x434f580. The guard on input+24 follows the call.
  If zero, output starts with input+16 and a zero tag. Otherwise the
  unsigned DIV at 0x38bdd3c or 0x38bdd4b supplies quotient and remainder.
  A nonzero remainder sets tag one and consumes one extra unit. Both
  decrements saturate. Even an exhausted count retains a nonzero tail.

## Implementation and comparison

The [Rust probe](lots.rs) extends the MIT [system balance harness](../RE-010-node115-system-full-balance-identity/).
Its map, balance and default types support the total-wei interpretation.
The conversion to lots is an external Rust ABI contract. The tests give
it identity scaling. The original name and purpose of the input counter
remain unknown. This is a local comparison of metadata and lot accounting.

The first build used IndexMap 2.10.0 with an array key, giving 525
bytes for the lookup versus 205, and 38 bytes for the default versus 50.
[model.sed](model.sed) models the second map and two scalars after the
balances using the [default comparison](../RE-004-node115-defaults-and-chain-next/).
The key writes the 20 bytes without a length prefix, following the
[typed key probe](../RE-002-node115-indexmap-key-link/).
[address.rs](address.rs) retains mutable lookup and entry to share
the hash routine. The rebuilt probe uses the IndexMap 2.7.1 rlib from
src/node115-risk-spot-hold-reserve and the original harness allocator.
The inline hint threshold is 325. In scratch builds 480 enlarged
the primary body to 732 bytes.

[replay.sh](replay.sh) builds the locked dependencies offline, then
appends the probe to a temporary copy of the library source. It omits the
library's crate-level forbid directive for the external call. Neither
shared object is loaded. The plain tuple return with two saturating_sub
operations measured 532 bytes. NonZeroU64, then_some and map_or with
an explicit count guard reproduce the three output stores together.

Two builds agree on the full 526-byte STT_FUNC and comparisons.
[bodies.bin](bodies.bin) preserves the unplaced bytes, 480 raw equal.
No difference remains outside 12 four-byte RELA fields. [census.json](census.json)
records every offset, kind and addend. Two PC32 addends are +76, for
the Once field at lazy base+80. All others are -4. The checker verifies
direct call roles, GOT destinations, both target Locations, the CIE,
FDE range and CFI ignoring trailing alignment zeros. No LSDA.

The 88-byte default at 0x64fd958 and 40-byte vtable at 0x6476b20
match before pointer placement. The default initializer resolves to
0x3d25c00. The vtable has null drop, size and alignment eight, then
0x3ced300 and 0x3c4c590. Source pointer relocations name the default,
vtable shim and call_once_force closure. The probe's metadata diagnostic has its own file and line.

The linked call and pointer destinations give five additional
complete comparisons in the same build. These are already credited
elsewhere. The two 102-byte functions have the same code and references
and are reported separately only to validate both vtable entries.

| Destination | Object bytes equal | Remaining fields |
| --- | ---: | --- |
| 0x45584b0 deque search | 289/289 | none |
| 0x3d25c00 default | 50/50 | none |
| 0x4716cc0 IndexMap get | 191/205 | hash, find, Location and bounds |
| 0x3ced300 shim | 90/102 | Location, unwrap, poison |
| 0x3c4c590 closure | 90/102 | same |

All differences are covered by object RELA placements. The linked
lookup calls its actual hash and find symbols. Their internals are
outside this comparison. The helper checks cover text and destinations,
with unwind comparison limited to the primary function.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and Rust 1.95.0. ThinLTO, optimization level 3,
256 codegen units, overflow checks enabled. Only synthetic Rust tests run.

```sh
p=research/work-items/RE-004-node115-spot-lot-remainder
bash "$p/replay.sh" >work/remainder.log
cmp "$p/offline.log" work/remainder.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38bdbe0 --stop-address=0x38bddee "$elf"
objdump -d -Mintel --start-address=0x2d1db1a --stop-address=0x2d1db5e "$elf"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Limits

[offline.log](offline.log) records both map modes, missing keys,
invalid pair, zero and exact unit, partial and exhausted counts,
wide division, 526 single-bit edits and 12 wrong placements. Changing
the address to all FE produces 542 bytes. One relocation-qualified
window, no duplicate helper or caller credit and no gate change.
Next trace the use of the partial lot by 0x2d1d880. The lot conversion, hash, find, Once and panic bodies,
all indirect callers, runtime behavior and full assets identity remain open.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x38bdbe0; the harness had that code in `the model lib.rs (base_token)`.
It is now `SpotMeta::base_token` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
model.sed now drops the model impl SpotMeta block, lots.rs declares the module (rustfmt::skip, since the file is padded), and replay.sh copies l1 next to probe.rs and remaps it to l1. replay.sh also remaps the local rust-src to /rustc/COMMIT: the committed census.json had gone stale on main after rust-src was installed on the build box (std Location paths). bodies.bin is unchanged; census.json changed in symbol hashes and in this Location (it had recorded probe.rs:70:24).
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
