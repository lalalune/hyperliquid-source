# RE-006 #3915 · Central perpetual orderbook priority at `0x2bc0050`

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `orderbook`, starting commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The starting registry had no comparison overlapping this FDE. The new
`research/byte-windows/ob-inlinedmaker-priority.json` proposes one window.

**Measured result.** Rust reproduced 782 of 877 bytes without adjustment
and all 777 bytes outside 25 independently checked four-byte RELA fields.
The other five equal bytes are inside those fields. Applying the documented
bindings to the compiler section in memory reproduces all 877 bytes.
The registered source is the unplaced rustc section in `rebuilt.hex`.
This result covers one function. The error enum and diagnostic data remain
partial, and no component gate change is requested.

## Reproduce

Run at repository root on Linux x86-64 with the pinned artifact present.
The capture used Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc
1.95.0 (59807616e, LLVM 22.1.2) and GNU binutils 2.42 for inspection.

```sh
set -eo pipefail
p=research/work-items/RE-006-i3915-inlinedmaker-priority
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier creates two temporary directories, runs the following command
from the packet directory once per directory, and reads the relocatable
ELF objects. The fixture binary uses the same Rust implementation.

```sh
rustc +1.95.0 --edition=2021 --crate-name priority --crate-type=lib -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Ccodegen-units=16 -Csave-temps -Cllvm-args=-inline-threshold=70 lib.rs --out-dir "$out"
rustc +1.95.0 --edition=2021 --cfg test -O -Coverflow-checks=yes lib.rs -o "$out/probe"
```

No Cargo graph or lockfile is used. `--write` regenerates the packet's
records, unplaced section and shard. Normal verification also checks for
overlap in the current registry. Only the separately authored Rust fixture
runs natively. The authenticated ELF is read and interpreted offline.

## Binary observations

* `0x2bc0050..0x2bc03bd` (end exclusive) is one complete 193-instruction
  FDE. `records.json` binds its file offset, CIE `0x103d604`, FDE
  `0x1187d80` and LSDA `0x26ae7c`. The full emitted STT_FUNC and
  section are 877 bytes. The two directories yielded identical function
  code, relocations, referenced constants and unwind records.
  Resolving the CIE personality, FDE start and LSDA pointers and checking
  the final padding gives matching CFI and a byte-identical LSDA.
* The call at `0x22effa3` inside `0x22efec0` uses the taker bid and
  executed lots. The call at `0x2c2e18b` inside `0x2c2e060` uses the
  resting-order inputs. Both caller FDEs decode completely. These are
  focused xrefs, with no claim of an exhaustive indirect-caller search.
* RSI, RDX, RCX, R8 and R9 carry bid, asset, price, lots and exchange.
  RDI is 16-byte-aligned return storage for a 112-byte result.
  Success writes tag `0x1a2` at +0 and amount at +8. The four
  observed failure tags have no projected amount.
* Special token +0x80 is an option. Absence gives `0x10a` before
  clearinghouse lookup. The price map at +0x318 uses the high-bit
  niche for a tree, otherwise a ring. Ring search calls `0x45547e0`.
  Missing prices reach slot `0x64e7168`. Global asset / 10000 selects
  a 0x510-byte clearinghouse via +0x7c0. The quote token is at +0x58.
* `0x2bc0207..0x2bc021c` rejects product overflow and products at or
  above signed MAX with `0x154`. `0x2bc0238..0x2bc0252` rejects a
  product above unsigned MAX / 10000 with `0x6d`, then scales by 100.
  The quote goes through slot `0x64e7810`. `0x2bc0287` calls
  `0x4217e60` with round-up enabled. Quotient overflow or a bid fraction
  above 1.01 yields `0xb6`. The fraction uses binary64 division by
  100,000,000, followed by multiplication and ceil. The helper's Rust
  models the observed finite and unsigned conversion guards.

## How the comparison is bounded

The Rust implementation adapts the concurrent MIT
[priority reconstruction](../RE-006-i3915-makers-priority/lib.rs) for
the two other instantiations. The central body retains a reference to the
spot state before taking the key's address and calls a separate scale
routine. The checked, nonzero scaling follows
[the exchange arithmetic](../../../src/exchange/src/token_scaling.rs).
The first checked-scale trial emitted 304 bytes against 299. Restoring
the nonzero filter fixed the overflow branch. A central trial that
materialized the key first emitted 877 bytes with 15 non-relocation
differences. Binding the spot reference first removed that instruction
reordering. Eager error conversion also generated an extra drop and
903 bytes. The successful path uses lazy conversion at the scale call.

`verify.py` verifies the following evidence without branch, stack,
register, inline-immediate or arbitrary data masks.

* `records[0]` retains raw diff offsets, every ELF field, mapped
  instruction address, destination, target/source hashes, reconstructed
  hash and unwind bytes. The 25 fields consist of 8 PLT32, 5 GOTPCREL
  and 12 PC32 with addend −4. Every displacement is checked against
  both the object record and a decoded input operand. Nine constant-pool
  references resolve to exact compiler-emitted scalars or SIMD vectors.
  The 43-byte unwrap message matches. GOT slots are resolved through
  the authenticated RELATIVE records. `_Unwind_Resume` resolves through
  the PLT and its JUMP_SLOT symbol.
* The `VecDeque` search helper is 289 bytes and matches raw.
  The second 299-byte compiler section agrees with `0x4217e60` on
  279 raw bytes and all 279 outside its five fields. The existing
  [asset registration](../RE-010-node115-exchange-leg/) already counts
  that range. Neither callee is registered again.
* The diagnostic vtable has the target size 112 and alignment 16, with
  drop and Debug pointers at 0 and 24. The Rust error variants model the
  exercised fieldless cases, enum niche, layout and nontrivial drop.
  Each local error drop has 56 bytes versus 842 in the target.
  The Debug implementation, full error representation, panic locations
  and complete transitive referents remain unresolved. Location records
  retain the target file and line and the actual compiler coordinates
  separately. Placement tests the destination arithmetic, without giving
  those objects identity credit.
* 35 priority and 13 scale negative controls reject modified instructions,
  all individual relocation fields, missing or inconsistent records,
  truncation and, for the priority function, a changed constant and LSDA.
  Helpers and data receive no additional window credit.

## Behavioral controls

`cases.py` interprets `0x2bc0050` and the actual lookup, conversion,
integer-division, rounding and exercised drop helpers. `fixture.rs`
supplies the Rust spot-price and quote implementations for this check
using the conversion rules in `src/exchange/src/priority.rs` and
`src/node115-assets/src/meta.rs`. Flat and wrapped rings, a single
tree leaf, missing prices, both markets, overflow thresholds, decimal
differences through 19 and the bid cutoff are included.

1,536 inputs matched in 409,463 interpreted instructions. The counts
were 504 successes, 168 rate/quotient errors, 336 conversion errors,
336 product errors and 192 missing-token errors. Status and active
success amounts compare exactly. Inactive error payloads use a zero
projection. The upstream [maker-step packet](../RE-006-i3915-inlinedmaker/)
also checks propagation into the fill and cleanup on all three paths.
No invalid decimal metadata, arbitrary market state, group debit, whole
engine, or native-node execution is covered. The next question is how
to reproduce the shared 842-byte error drops and their full payload
layouts without synthetic enum variants.
