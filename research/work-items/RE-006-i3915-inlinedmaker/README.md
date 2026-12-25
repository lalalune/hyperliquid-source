# RE-006 #3915 · Per-maker decision and leg construction in the central orderbook

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `orderbook`, base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

**Measured result.** The independent Rust step and constructor agreed
with all three target paths on 601 primary cases and 448 additional
cases through real priority arithmetic per path. All 3,147 paired
comparisons passed. This packet adds no byte windows. The starting
catalogue had neither windows nor extent comparisons overlapping
`0x23f5460..0x23f64bc` or `0x22efec0..0x22f0275`. Both still have
unresolved compiler differences. The [priority helper](../RE-006-i3915-inlinedmaker-priority/)
has its own comparison. No progress gate change is requested.

## Reproduce

Run at the repository root with the authenticated node artifact available.
Captured on Linux x86-64 with Python 3.12.3, Capstone 5.0.7, pyelftools
0.32, GNU binutils 2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
set -eo pipefail
p=research/work-items/RE-006-i3915-inlinedmaker
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates `records.json` and `instructions.tsv`.
The verifier compiles the Rust fixture driver and two independent
post-ThinLTO object sets in temporary directories, using these commands
with fresh paths. No Cargo project or lockfile is involved.

```sh
rustc +1.95.0 --edition=2021 -O --cfg replay "$p/model.rs" -o "$out/model"
rustc +1.95.0 --edition=2021 --crate-name inlined --crate-type=staticlib -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes -Crelocation-model=pie -Clto=thin -Ccodegen-units=16 -Csave-temps -Cpanic=unwind "$p/model.rs" --out-dir "$out"
```

Only the independent fixture binary runs natively. All target paths use
the static `tools/x86_115.py` interpreter. The two modes share the
decision and constructor Rust. Fixture mode supplies dependencies and
adds observable clone and drop events. The static library leaves helper
implementations external. `allocator.rs` reuses the MIT global allocator
declarations from [the earlier FDE reconstruction](../RE-006-node115-orderbook-fde-rebuild/lib_jem.rs).
The parallel timed maker reconstruction supplied initial layout leads.
Names and types below are proposed interpretations of the measured
offsets and live operands.

## What is new

[The earlier multi-market study](../RE-006-node115-i3915-b/) starts at
the fee arguments. [The fill-priority comparison](../RE-010-node115-exchange-perp-fill-priority/)
checks selected amounts. [The whole-call test](../RE-006-node115-whole-match-call/)
covers the timed path in an order sequence. Here the unit of comparison
is a full maker decision from its first instruction, including both real
leg constructors, ownership of populated builder vectors, exceptional
exits selected by the actual exception tables, the full active fill,
and destruction after return. Identical cases run against three separate
target FDEs. The errors and the cleanup paths are checked together.

| Path | Step VA, end exclusive | Constructor VA, end exclusive | Engine and two direct calls |
| --- | --- | --- | --- |
| Central | `23f5460..23f64bc` | `22efec0..22f0275` | `23ebea0` at `23ecf75` and `23ed07b` |
| Timed | `5911dd0..591273f` | `50bdcd0..50be0e8` | `5901dd0` at `5902f5b` and `590306b` |
| Timed, shifted | `5912740..59130af` | `50be0f0..50be508` | `5909b30` at `590acbb` and `590adcb` |

All table addresses are hexadecimal. `bounds.py` checks each complete
caller FDE and both calls within it. The central step and constructor
begin at file offsets `0x23f4460` and `0x22eeec0`. `instructions.tsv`
contains all 890 decoded rows with raw instruction bytes and separate
primary and synthetic visit counts. `records.json` binds FDEs, ranges,
hashes, jump destinations, call operands, GOT slots and resolved
addresses, data bytes and dynamic references, exception tables and
compiled sections. Jump rows list the taken and fall-through VA and
each suite's counts for those two outcomes. Conditional branches and
all nonzero landing pads must reach actual decoded instructions.
Call rows also record their LSDA landing VA when present.

## Observations and interpretation

* The entry takes the decision output, global asset, maker, exchange,
  taker and remaining lots in RDI, RSI, RDX, RCX, R8 and R9. The market
  check at `0x23f5498` precedes even the zero-remaining return. Asset /
  10000 indexes 0x510-byte clearinghouses. The error vtable at
  `0x648c5f8` has destructor `0x44e0810`, size 112, alignment 16 and
  formatter `0x46ef6d0`. The missing-house location resolves to
  `l1/src/dex_registry/clearinghouses.rs` line 11 column 29.
* Initial reason 3, absent fill (tag 2), absent rejection (high bit
  plus 27) and unchanged remainder precede user checks. Equal 20-byte
  addresses or two members of the reserved pair give reason 2.
  The reserved predicate `0x421a520` is interpreted. The fixture
  addresses are constants exercised by that predicate. With reduction
  enabled a zero or wrong-sign position gives reason 1, taking the
  Once slow path only when its state word is nonzero. The input ELF
  stores 3 at `0x64f01d8`. Replay varies zero and nonzero states at the
  boundary. An admissible position limits lots by unsigned absolute
  value, including signed MIN. Clipping below both maker lots and
  remaining quantity sets reason 1.
* Maker then taker use fee slot `0x64e5b18` and capacity slot
  `0x64e5b20`. Fee input offsets +0, +8, +16, +24 and +44..46
  carry builder pointer, asset, exchange tracker, user, mode, role
  and side. Capacity receives zeroed trade data at `0x4553c0` and a
  zero stack argument. A binding maker limit sets reason 0. A binding
  taker limit replaces the returned remainder with the limit. Its
  wider allowance selects high-bit tag 3 if below the previous quantity,
  4 otherwise. Either zero limit terminates before the constructors.
* `0x23f5aa2` and `0x23f5ac1` call `0x22efec0` for indices 0 then 1.
  The 12 context pointers include side-ordered users, clearinghouse,
  global asset, maker, bid, price, executed lots, exchange, taker ID,
  optional extra word, client ID and builder. Side selection uses the
  maker byte at +0xd2. Each leg has a present position, the maker gets
  no priority, and a present taker bid calls `0x2bc0050` even when
  its payload is zero. A non-`0x1a2` status is dropped before storing
  a **present zero**. The maker's optional extra word is absent.
* A leg is 0x120 bytes. Position, extra and priority options start at
  +0, +0x10 and +0x20. Detail tag +0x30 is always 2 here. The builder
  option starts at +0xb8. High-bit-only capacity means absent. A
  present empty clone has capacity and length zero and pointer 8.
  A populated clone allocates exactly 32 times its length and copies
  each row from the correct side, discarding spare capacity. The fee
  and builder user follow the vector. Order ID, user and client option
  begin at +0xf0, +0xf8 and +0x10c. Replay compares the full active
  contents and checks ownership independently of pointer values.
* The fill holds both legs, then price, asset, lots, notional, zero,
  three clock words and taker side at +0x240 through +0x274. Product
  overflow and products at or above signed MAX clean up the pair before
  the failed unwrap at `0x23f5e3f`. Both target Location objects identify
  `l1/src/book/book/impl_insert_order.rs` line 744 column 91.
* `0x23f6264` calls `0x4486790` through `0x64e4f70`. The interpreter
  checks both side validations and the seven context pointers at
  `0x469b990`. Bits 0 and 8 are required for acceptance. On rejection,
  a failed maker takes precedence and sets reason 0. Otherwise a failed
  taker sets tag 3 and remaining quantity zero. Ordinary acceptance
  leaves earlier limit/reason updates intact. The 0x2a8-byte output
  has fill, rejection, remainder and reason at +0, +0x278, +0x298
  and +0x2a0 respectively.

## Differences between copies

The central 4,188-byte step uses 38 calls. Both 2,415-byte steps
use 35. On the primary inputs, the central step makes 1,300 copies
of 136 bytes within its split transfers. Each timed path uses 960
copies of 288, 480 of 576 and 410 of 568. Its first three use an
R15-held `memcpy` address. All three paths transfer 622 bytes on
each of 298 accepted tails and 680 bytes for 500 normal returns.

The central rejection and bad-product exits separately inline eight
sized-free calls. Each tests the builder capacity doubled modulo
2^64, then tests the detail tag against 2 and the nested capacity
for signed positivity. The timed paths call `0x5b118c0` for these
two exits. The central function retains the first tag in stack slot
+0x108 across validation. The other copies re-read it at acceptance.
Only the synthetic test that overwrites that tag through a purportedly
shared callback observes a discrepancy.

`records.json` accounts for every differing encoded instruction
between the two timed steps. 30 RIP-relative fields and 14 direct
calls differ, plus five layout operands shifted by +0xb70 for
clearinghouse length, pointer, mode and two tracker references.
The clock stays at +0x60. The two timed constructors differ at seven
RIP fields and two calls, with no layout shifts. Their priority
callees differ at 20 RIP fields, eight calls and two layout operands.
The 949-byte central constructor has no checked allocation-size
branch. The 1,048-byte timed constructors reject out-of-range lengths
before allocating. All three request alignment 8 on allocation failure.

## Verification and limits

Per copy, the primary 601 cases give 298 fills, 202 no-fill returns
and 101 transfers through 11 LSDA call sites. The latter comprise
70 invalid products, three missing clearinghouses and 28 injected
failures. At a throwing boundary the interpreter restores the parent
frame's nonvolatile registers, stack and exception argument and
selects the pad from the real LSDA. This checks the cleanup after
transfer. It does not execute a system unwinder. The central LSDA
has 12 rows and six pads, compared with 15 rows and eight pads in
each timed copy. A failure during second construction releases the
first leg. A failed margin callback releases the pair. Successful
transfers release via the optional result drop after return.

| Body | Primary instruction visits | Primary conditions both ways | Including synthetic visits | Including synthetic conditions both ways |
| --- | --- | --- | --- | --- |
| Central step | 673/696 | 25/32 | 696/696 | 31/32 |
| Central constructor | 191/194 | 7/9 | 194/194 | 9/9 |
| Each timed step | 438/445 | 22/26 | 445/445 | 25/26 |
| Each timed constructor | 228/234 | 7/15 | 234/234 | 11/15 |

Instruction counts measure distinct addresses reached. The synthetic
sets (34 central, 36 per timed copy) inject nested payloads, an owned
rejection, null allocations, impossible lengths, tag changes, nested
unwind and unexpected returns to a trap. They run only in interpreter
memory. A trap counts as reached. No malformed Rust objects are
constructed. The remaining rejection branch at `0x23f6389` would
require both margin bits to pass after failing the same test.
The four one-way timed constructor checks follow from accepted
allocation sizes where a zero byte count and zero length imply one
another. These tests establish no valid execution of dormant variants.

The 41 central conditional inversions produced 16 changed traces,
22 failed invariants and two interpreter halts on primary cases.
Inverting `0x23f6498` survived the primary set. An injected positive
owned rejection then exposed the omitted deallocation. Ten additional
one-byte changes to non-branch fields were detected, including both
clone strides, margin mask and two distinct transfer lengths.

In the primary set, position, fee, capacity, Once, priority, inner
side validation and allocator/memcpy are checked boundary contracts.
Actual target constructors, the reserved predicate, margin dispatcher
and exercised drops are interpreted. No outstanding clone is allowed
after cleanup. `charge.py` adds 448 cases per path through the real
`0x2bc0050`, `0x57ccb40` or `0x57ccf00` with a single unit-price
token and equal scales. Each path gave 56 absent bids, 120 successes,
42 conversion errors, 48 rate errors, 98 missing tokens and 84
`0x154` product errors dropped before the invalid-product exit.
These cases include capped quantities and cleanup after validation
failure. They use a separate Rust calculation for the unit-price
domain. Additional helpers and arguments are in the records.

### Compiler comparison and remaining work

Two isolated builds agree on the complete emitted Rust sections
and their relocation records. `records.json` retains unplaced compiler
hex, raw unequal offsets for the equal-length constructor and the
full target disassembly is in `instructions.tsv`. The model uses
a valid-slice size invariant for the central unchecked builder clone.
Error variants outside the observed fieldless cases and the dormant
detail fields constrain layout and drop behavior only.

* `step` emits 4,287 bytes, 703 instructions and 37 calls. Target
  counters are 4,188, 696 and 38. There is no aligned byte score.
  Alternative checked-multiply, move and closure formulations changed
  copy placement and code size without resolving the call sequence.
* `build_leg` emits 949 bytes and 194 instructions. 884 bytes match
  raw. Eight real four-byte relocation fields account for 29 unequal
  bytes. The remaining 36 unequal bytes are 18 stack displacements.
  Rust uses +0x90 for the priority response and +0x110 for the
  displaced error. The target uses the reverse assignment. An
  explicit early return and drop gave the desired slot order but
  duplicated a tag assignment and grew to 955 bytes. No stack fields
  or other operands were masked. Four altered compiler-body controls
  were rejected.

These are scoped behavioral and structural results. No portable Rust
ABI, entire exchange state, error formatting, unrestricted callback
semantics, settlement, whole engine or ELF equivalence follows. The
next question is which Rust lifetime arrangement keeps the shared
success/error continuation while placing the two 112-byte objects
in the target order.
