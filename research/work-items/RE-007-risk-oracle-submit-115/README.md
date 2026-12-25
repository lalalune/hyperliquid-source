# RE-007 #3916 · What reaches the reference oracle's per-signer map?

Risk · Linux x86-64 node #115 · SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source baseline `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

The complete write loop matches **1,188/1,231 bytes raw and 1,179/1,179
outside 13 four-byte relocation operands**. This is the only new range.
The [admission and retention analysis](../RE-010-node115-reference-prices/)
describes one caller. Here the oracle consumes the resulting map, queries
risk information and stores each observation under the original signer.

## Evidence

[offline.log](offline.log) records all instructions in three complete FDEs,
the raw compiler bytes and the three decoded callers. [records.json](records.json)
records hashes, exact fields, call destinations, exception tables and
comparison results. Addresses below are ELF VAs. File offsets of the
primary body are `0x366e430..0x366e8ff`.

| FDE | Raw | Outside relocations | Four-byte fields |
| --- | ---: | ---: | --- |
| `0x366f430..0x366f8ff` | 1188/1231 | 1179/1179 | 9 PLT32, 4 GOTPCREL |
| `0x390cf80..0x390d32a` | 906/938 | 906/906 | 6 GOTPCREL, 2 PC32 |
| `0x36d4db0..0x36d4e0a` | 83/90 | 82/82 | 1 PLT32, 1 GOTPCREL |

* The only RELATIVE slot for the tracker is `0x64e79c8`. The three
  `.text` RIP-relative indirect calls through it are `0x2bf26c5`,
  `0x54ce1ea` and `0x54cedfa`. All three pass the stack regions at
  +144 and +16 in RCX and R8, and R12 in R9.
* `0x366f500` consumes 24-byte compact rows. `0x366f588` calls
  `dying_next` for trees and reads 16-byte keys and 8-byte values.
  `0x366f63e` resolves the [policy](../RE-007-risk-duration-policy-115/)
  at owner +64. The returned mode and flags do not control these writes.
* Perpetual keys select an asset by original index modulo 10,000.
  A miss sends tag 100 and the original index to `0x36dae30`. A hit
  passes asset +24 to [margin resolution](../RE-007-node115-margin-resolver/).
  The first tier supplies byte +24, with a fallback of 3 for an empty
  table. All normal paths continue to insertion. The apparent scratch
  byte copied at `0x366f76a` emerges from a Rust `Result<u8, Failure>`
  and destruction of its error variant. Its value on error has no
  established meaning.
* `0x366f7e0` and `0x366f7eb` call [entry](../RE-001-node115-l1map-oracle-entries/)
  and [or_insert_with](../RE-001-node115-foundation-l1map-entry-wave2/).
  This agrees with the 16-byte outer key and 56-byte value of the
  superseding entry match. `0x366f832` passes a 20-byte signer and
  24-byte value containing price +0 and 12-byte timestamp +8 to
  `0x3ce27c0`. After draining, `0x366f8cd` calls `0x3ce3ee0` at
  owner +32 even for empty input. The landing pad calls `0x36d4db0`
  before resuming the unwind.

## Implementation and comparison

[submit.rs](submit.rs) uses the MIT duration packet's key and map shapes,
the iterator form in [RE-010](../RE-010-i3912-l1map-iterator-drops/) and
the allocator boundary from [RE-008](../RE-008-i3928-l1map-entry-3cd31a0/).
The explicit safe `ManuallyDrop` transfer keeps all four input words together
before variant selection. A direct match instead compiled to 1,247 bytes.
Grouping tier resolution in a separate module recovered the observed load
order. Keeping the cross-crate policy call opaque preserved both key copies.
The allocator adapter delegates only the test executable's storage to libc.

The two other rows above compare existing iterator windows as dependencies
from the same builds. All three comparisons use whole unmodified STT_FUNC
sections. The checker binds every RELA to the decoded operand, checks the
target slots, the unwind PLT import and the corresponding linked fixture
edges, including the five direct forwarding functions. The two iterator
panic locations match the rustc source path, line and column after the
documented rust-src path remap. CFI and LSDA checks account separately for
placement, CIE links and personality indirection. No instruction, branch,
register or stack displacement is normalized.

[trials.rs](trials.rs) checks 426 successful calls and 18,714 writes per
clean build. Cases cover wrapped and empty deques, multi-level trees,
all three modes, the 64/65 promotion boundary, distinct signers, overwrites
and empty, built-in and custom tiers. Eight missing-table unwinds check
earlier writes, absent cooldown and stable live allocation counts.
Every non-relocation byte is individually flipped. Target operands, slots,
missing RELAs and truncation are also challenged. Changing the modulo,
price or empty cooldown breaks trials. A fallback change to 4 alters code
but passes trials because the tier result is discarded. Changing the
[initial bucket](../RE-001-node115-bucket-window-identity/) in the linked
helper breaks trials while preserving the complete caller object.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.32,
Capstone 5.0.7, Rust 1.95.0 with rust-src and a writable `work/` directory.
[verify.py](verify.py) builds `src/node115-base` once per replay using the
existing lockfile offline. Two separate clean probe directories each build
the Rust inputs and run the linked test executable. Exact commands and
input hashes are in the log. Only independent local code runs.

```sh
p=research/work-items/RE-007-risk-oracle-submit-115
python3 -B "$p/verify.py" >work/risk-oracle-submit-115.log
grep -E '^(clean build|controls |submit.bin|records.json)' work/risk-oracle-submit-115.log
rustfmt +1.95.0 --edition 2021 --config skip_children=true --check "$p"/*.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two clean builds must match each other byte for byte in one checkout.
The compiler assigns different private symbol hashes to four wrappers
when the path to the Cargo dependency changes. The archived log preserves
the original symbols. To compare against that record, the checker first
follows each fresh symbol to its linked forwarding jump and destination.
It then allows only the 16 hex digits in the `submit` symbols for `entry`,
`ensure`, `insert` and `cooldown` at the four specific relocation offsets to
vary. A swapped wrapper name and an altered relocation kind must fail.
The record hash printed during replay covers its local spellings. All
instruction bytes, relocation geometry and other symbol names stay fixed.

## Limits

Field names, the unused RSI argument and original Rust types remain
inferences. [support.rs](support.rs) links the reconstructed L1Map, chrono,
policy and margin logic with tracing. Only the leading vector in its local
metadata adapter is read directly by the tracker. The resolver receives
a separately initialized store. Its layout beyond that vector, native error
cleanup, the allocator, the full callee graph and whole-ELF identity remain
outside this comparison. No gate change is claimed. Next, determine which
bucket transitions consume these per-signer observations.
