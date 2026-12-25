# RE-007 #3916 · Can one Rust debit reproduce both spot distributions?

Risk, Linux x86-64 node #115, `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Both complete
`split` bodies match outside compiler relocations. No gate requested.

## Evidence

Exclusive ends, ELF virtual addresses. [Records](records.json) include
the old unmatched body hashes, every reference and branch, both unwind
programs and helper results. [Offline log](offline.log) includes caller
slices, raw object, target and linked bodies, diagnostics and tests.

| FDE | Range | Prior Rust | New Rust and target | Raw equal | RELA fields | Outside fields | Branches |
|---|---|---:|---:|---:|---:|---:|---:|
| 0xfcc310 | 0x5aefb10..0x5aefea7 | 909 | 919 | 798 | 35 | 779/779 | 28 |
| 0xcfa3c8 | 0x22e6390..0x22e6785 | 1,044 | 1,013 | 878 | 38 | 861/861 | 24 |

The direct calls at 0x555bb39, 0x555ccf9 and 0x2c2620c load the token
from +0x88, request from +0x60 and copy 21 bytes from +0x90 for R8.
The probe models six register arguments. An additional pushed word goes
unused in both bodies. Field and type names below are inferences.

* The ledger has metadata at +0x10, users at +0x370, pool at +0x530
  and tracking at +0x590. The keyed lookup hashes 20 raw bytes, with
  the final four also compared in the 112-byte bucket search. At
  0x26f74ac..0x26f74fb the vacant case initializes two empty headers
  and two zero words. The 80-byte user value models those headers
  as adaptive maps. Only the first map is used here.
* At 0x5aefb7a and 0x22e642d a wrapping LEA is followed by unsigned
  comparisons with total and hold. Charge the request when the sum
  is at most total and at least hold. Otherwise take total minus hold,
  reporting borrow and flooring at zero. Temporarily add to hold, debit
  total with checked subtraction, then release hold. For hold ≤ total
  this implies paid ≤ total − hold. Even an excessive hold pays zero.
  A checked debit panic is therefore tested separately.
* A positive first signed word, nonnegative second word and enabled
  R8 tag credit the first address up to the paid amount. The second
  credit uses the remainder and the metadata call through 0x64e4eb0.
  Its producer at 0x3d4e900 stores a full tag word at 0x3d4eb3f.
  Both callers compare the low dword to one and use address +8 and
  amount +32 only on success. Both credit paths track before adding,
  even for zero. A larger second credit is applied in full before
  reporting borrow and leaving zero for the pool. Additions saturate.

## Implementation and comparison

[debit.rs](debit.rs) adapts the MIT [plain](../RE-007-risk-spot-debit/)
and [keyed](../RE-007-risk-spot-keyed-debit/) probes. A filtered checked
sum with a separate optional result preserves the two comparisons.
Passing the credit key by value keeps independent lookup and tracking
copies. [metadata.rs](metadata.rs) adapts the MIT
[recipient](../RE-004-spot-recipient-115/) with an explicit tag and a
payload initialized only on success. Its 606-byte producer agrees outside
16 fields. All binary64 operands, the 289-byte search, panic location
and unwrap call are checked against the linked rebuild. A byte-wide
tag control keeps both lengths and RELAs, changing only 0x5aefcd7 and
0x22e65aa from `83` to `80`. Both comparisons reject it.

[build.sh](build.sh) compiles the same debit twice per configuration.
Temporary copies vary only inline hints on the repository's L1Map and
vendored IndexMap 2.7.1. Plain keeps outer entry and insert_unique
out of line. Keyed keeps core entry out of line. Both keep hash and
or_default separate. Additional map and slice consumers keep the hash
writer shared. Both copies of each object and linked executable agree.
The prior unequal lengths remain recorded in the original packets.

[verify.py](verify.py) compares complete STT_FUNC and FDE ranges, CIE,
CFA including padding and absent LSDA. Only 73 four-byte PC32, PLT32
and GOTPCREL fields with addend −4 are masked. The [candidate](bodies.bin)
contains untouched compiler output. Placing those fields at the fixed
role destinations reproduces 1,932/1,932 bytes. This uses the observed
layout. The independently linked executables are also checked against
their own symbols, slots and source locations. Changing the low bit of
each of 1,932 bytes in turn fails either the unmasked comparison or
placement. Redirecting each field and shifting each complete window by ±1
also fails.

[Fixtures](cases.rs) run the linked Rust only. They cover threshold and
wrap cases, signed gates, aliasing, absent rows, 65 users and 65 tokens,
each saturating destination, and report sites via the real event recorder.
At rate 100000 the binary64 input 2^53 + 1 rounds down by one and
2^53 + 3 rounds up by one. For 100 paid, rates 101000 and 101001
credit 101 and zero. Membership suppresses the amount. A missing token
panics at `spot_meta.rs:119:33` after the payer and first credit change,
before pool insertion. The isolated debit failure reports
`spot_clearinghouse/types.rs:159:50`. Both use the same verified 43-byte
message at 0x46e992 and `unwrap_failed` at 0x1680c10.

The [original candidates](before/) at the reference revision had lengths
909 and 1,044. Their SHA-256 digests and extents remain rejection controls.
The independent [plain](../RE-007-risk-spot-debit/) and
[keyed](../RE-007-risk-spot-keyed-debit/) rebuilds now produce the same
unplaced bodies as this single-source pair. The new [placed pair](placed.bin)
resolves the 73 compiler operands from the role schedules, checks each
against the linked call or location and compares all 1,932 bytes without
a mask. The registry retains the independent objects as prior candidates.
Both placements rely on the verified addresses in this build of #115.

## Reproduce

Run from repository root on Linux x86-64 with rustc and Cargo 1.95.0,
a C build toolchain, GNU binutils, Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. The replay records input hashes and versions, uses
the existing locked offline keyed-refresh and overflow-event graphs,
and builds under ignored `work/`. The optimized debit and IndexMap use
one codegen unit. Metadata and the unchanged event crate use 16 and
overflow checks are enabled. Cargo supplies the event dependencies.
Building the event crate via Cargo first gave different symbol suffixes
in two checkouts. Direct rustc with a repository-relative path keeps
the full event symbol reproducible without masking any part of it.
The captured node is read statically. All fixture state is synthetic.

```sh
p=research/work-items/RE-007-risk-spotdebit-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$p"/{debit,cases,metadata}.rs
mkdir -p work
bash "$p/replay.sh" >work/spotdebit.log
cmp "$p/offline.log" work/spotdebit.log
```

## Results and limitations

The same build also qualifies the 369-byte event recorder, 1,085-byte
tracker via a six-byte local jump adapter, keyed hash, plain user default
and both pool defaults. The keyed writer agrees on all 471 bytes.
No additional helper window is requested. Several linked helper sizes
still differ, including outer entry (154 vs 378), keyed entry (124 vs
368), keyed user default (1,274 vs 1,218), token and pool entry and
balance default. The exact source types, valid metadata reachability,
transitive dependencies, original linker and whole node remain open.
Next check whether an out-of-line reserve operation reproduces the
five-argument call in 0x26f7480 and closes its remaining size difference.
