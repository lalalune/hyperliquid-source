# RE-006 #3915 spot order removal and hold adjustment

Component `orderbook`, Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

Which fields survive removal and how do they affect the user counters and
spot holds? Both spot callers use the returned side, price and **remaining
quantity**. The counter reads the earlier kind. A failed active-set removal
skips the counter and still reaches the balance update. A waiting removal
passes zero quantity and still performs the update on valid metadata.

The Rust comparison covers both whole FDEs. Their extents remain unmatched.
[Step 2 B](../RE-006-node115-i3915-step2-b/) independently recovered these
entry points and tested the inner map, unlink and set operations. Its two
3,175-byte mismatches were already registered on `origin/main` at
`6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0` when rechecked. This packet
adds paired 2,863-byte symbols, cleanup paths and an interpretation of the
downstream counter and hold effects, including a run joined to that earlier
harness. [candidates.json](candidates.json) is local evidence only. Both
intervals retain their existing registrations. No byte or gate credit.

## Reproduction

Run offline from the repository root on Linux x86-64 with the local
artifact, Rust 1.95.0 (LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. The recorded host permitted CPU 0.

```sh
set -eu
d=research/work-items/RE-006-i3915-levelspot
mkdir -p work/levelspot
export WORK="$PWD/work/levelspot"
(cd "$d" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$d/probe.rs" "$d/event.rs"
taskset -c 0 python3 -B "$d/compare.py" >"$WORK/verify.log"
diff -u "$d/offline.log" "$WORK/verify.log"
taskset -c 0 python3 -B "$d/joined.py" >"$WORK/joined-verify.log"
diff -u "$d/joined.log" "$WORK/joined-verify.log"
objdump -d -Mintel --start-address=0x58e1400 --stop-address=0x58e2a74 artifacts/node/115/hl-node
```

[compare.py](compare.py) checks the full target digest and ELF records.
It builds the two Rust files twice in fresh directories and compiles two
alternatives serially. Direct rustc uses the standard library and the
local event rlib. There is no Cargo graph or final native link. Exact
options and hashes are in [offline.log](offline.log). The runs use static
decoding and bounded interpretation of synthetic data. There is no native
execution of captured code, real user data or public networking.

[joined.py](joined.py) imports only the hash-checked
[paths.py](../RE-006-node115-i3915-step2-b/paths.py) harness introduced by
`c5be2edb3fcc49f52282da86c0790cf0a2361805` in addition to this packet and
its dependencies. The recorded build checkout predates that file. It used
the identical file from the newer checkout in scratch via
`--harness "$WORK/restored/paths.py"`. The digest is in
[joined.log](joined.log). To reproduce that exact invocation with a Git
checkout containing the commit, use these commands.

```sh
mkdir -p "$WORK/restored"
git show c5be2edb3fcc49f52282da86c0790cf0a2361805:research/work-items/RE-006-node115-i3915-step2-b/paths.py >"$WORK/restored/paths.py"
taskset -c 0 python3 -B "$d/joined.py" --harness "$WORK/restored/paths.py" >"$WORK/joined-verify.log"
diff -u "$d/joined.log" "$WORK/joined-verify.log"
```

Both scripts compare retained outputs by default. Initial capture used
the same invocations with `--write`, redirecting stdout to the two packet
logs. The primary comparison and the joined replay have distinct fixtures
and denominators.

## Observed boundaries and references

All addresses are ELF VAs with exclusive ends. The shared CIE is 0x103d604.
Each 2,868-byte FDE contains 556 instructions, 31 conditional branches,
six register saves, a 0x638-byte stack adjustment, a normal return and
cleanup blocks. Branches land on instruction boundaries in the FDE. Each
LSDA encodes 27 call-site rows in 168 identical bytes. The 12-byte gaps
before the next function starts are excluded. Low and high label the
smaller and larger world displacements.

| Layout | Start | End | FDE | LSDA | Counter |
|---|---|---|---|---|---|
| low | 0x58e1f40 | 0x58e2a74 | 0x13898b0 | 0x3d69e0 | 0x5913430 |
| high | 0x58e1400 | 0x58e1f34 | 0x138985c | 0x3d6934 | 0x5913b20 |

Scanning .text for E8/E9 destinations and decoding from each containing
FDE found four direct calls per entry. Low has sites 0x555e669, 0x58e0aec,
0x58f431d and 0x5907d24. High has sites 0x55602f9, 0x58e0f4c, 0x58f48dd
and 0x590fa84. There are zero RELATIVE references to these entries.
Computed callers remain open.

[records.json](records.json) preserves the complete call lists as
`[instruction offset, inferred role, destination or GOT slot, landing pad offset]`,
the FDE, CIE and LSDA bytes, file offsets, Rust symbols and RELAs, helper
boundaries and edges, and GOT resolutions. Within the target pair the
one changed field displacement is the double load at +0x63e, world +0xa58
or +0x15c8. The calls at +0x53c and +0x969 select the corresponding counter.
Remaining differences are PC-relative references. The compiled pair's
double load is at +0x64e.

GOT 0x64df508 has the GLOB_DAT relocation for memcpy. The load at +0x551
feeds register calls at +0x55d and +0x596 through saved R15. The checker
tracks this load within the basic block and checks the synthetic register
value at both calls. The unwind PLT at 0x63f0a50 uses 0x64ee178 for
`_Unwind_Resume`. The three RIP-relative data LEAs at +0xa36, +0xa3d and
+0xa44 select the unwrap message at 0x91f9eb, integer error vtable at
0x64a35e0 with formatter 0x51322d0 and location at 0x64a3508 pointing to
`l1/src/book/level.rs` line 32 column 54. Source locations and formatter
implementations are distinct. The probe checks roles before placement.

## Wrapper observations and inferred roles

The argument model is RDI book, RSI order ID, RDX pointer to a 20-byte user,
RCX world, R8 journal and R9 low byte reason. AL carries the success flag.
Offsets are relative to the stated object or either entry.

- Calls to 0x58e5b60, 0x58e6f10 and 0x58e5510 precede user lookup via
  0x4dc18a0 and 0x4da7880 at book +0xe8. The take at 0x4dde1c0 reads
  state +0x20. Tag 3 selects the slab. The other tags pass the 216-byte
  waiting value to 0x58eeb20 with metadata at world +0x90. Terms start
  at +8 for tag 2 and +0 for tags 0 and 1. The optional linked allocation
  uses 32-byte elements with checked size and allocation. Journal append
  precedes the tracker (GOT 0x64e5a40 to 0x434dca0) and counter. The
  waiting counter reads terms +0x48.
- A slab ID hit at 0x4e37a10 updates the tracker before bounds and free
  tag checks on book +0x80. The stride is 0x110. Price at slot +0xb0 must
  fit i64. Side at +0xd2 chooses negative price for 0 and positive for 1.
  The side starts at book +0xa8 plus 32 times that byte. Kind is read
  from slot +0x68 before unlink.
- The high-bit-only sentinel selects a tree with keys at +0x588,
  length at +0x5e2, children at +0x5e8 and 128-byte values. The ring
  uses 0x57f3ce0, checks logical bounds, wraps by capacity and addresses
  the value at +8 of a 136-byte pair. A hit calls 0x518e690 with the
  12-byte clock at world +0x60, the layout-specific double and slab.
  A miss still calls 0x58dfbc0 at +0x68c with a null stack argument.
  Result tag 2 stops the path. Otherwise the flag following the returned
  272-byte order gates 0x4dded40 and optional level drop at 0x5946f70.
- The first 168 bytes from 0x58eb380 form the resting row. Its optional
  linked vector is cloned via 0x5b45a00. After append the second lookup
  uses 0x4dc18a0 and 0x4da48b0. Removal via 0x51d5010 from state +0x40
  gates the counter. At +0x8cf the load from RSP +0x480 selects +0xe0
  in the returned order at RSP +0x3a0.
- Both paths publish a 712-byte event with tag 3, high-bit-only marker
  at +8, row at +16, linked data at +184, clock at +240, user at +252
  and reason at +272. A full vector calls GOT 0x64e4f88 to 0x5962310.
  Length increments after the copy. The result tag is checked before
  common release at +0x9da. Normal cleanup releases child and linked
  capacity at 8 and 32 bytes per item respectively.

The [perpetual pair](../RE-006-i3915-levelperp/) selects a market by
unsigned asset division by 10,000 and uses a 696-byte journal stride.
Its slab path releases using the pre-unlink side and returned +0xe8
original quantity. Here the whole asset reaches the spot release,
including after a successful waiting removal.

## Counter and hold effects

[ledger.py](ledger.py) interprets both 586-byte counter FDEs against
synthetic map results. The count map starts at world +0x968 or +0x14d8.
The user count at +0x20 decreases with saturation. A full-width kind equal
to 10 also decrements the aggregate at map +0x100 and checks a secondary
entry. A present tree or ring row above one is decremented. At zero or
one the helper requests removal through 0x4da8ba0. The recorded flag
describes that callback, which leaves the synthetic backing bytes in place.
The final append via 0x51d4750 receives tag 1 and the asset. The kind
266 fixture distinguishes this comparison from a low-byte test.

The release call through GOT 0x64e5a50 reaches the 317-byte FDE at
0x3c0daf0. Its arguments are world +0x80, the original user pointer,
asset, side, price and residual quantity. It flips the side for the
277-byte conversion at 0x3c479c0. In the configured pair, release input
side 0 selects token 3 and quantity times price. Side 1 selects token 2
and quantity times ten to the token decimal difference. Independent
integer arithmetic checks each outcome using a u64 bound.

The test pair map has four entries. A missing pair, missing token or decimal
difference outside 0 through 19 on the scaling path reaches the corresponding
report. Product overflow returns an absent amount and skips the debit.
A valid zero amount still follows the user lookup, token entry and update
sequence. A debit above the hold reports a shortfall and leaves zero.

In the primary baseline, synthetic unlink deliberately changes side 0 to 1,
price 31,337 to 31,360, kind 10 to 11 and residual quantity 181 to 177.
Original quantity stays 300. At scale 3, token 2 loses 177,000 and the
hold changes from 1,234,567 to 1,057,567. The counter receives 10 and
each tracked count falls from 3 to 2. With side reversed and a hold of 17
the product is 5,550,720 and the hold reaches zero. A waiting order with
side 0 passes 0, 31,337 and 0 and leaves the hold unchanged.

## Independent implementation and comparison

[probe.rs](probe.rs), [event.rs](event.rs), [compare.py](compare.py) and
[replay.py](replay.py) adapt the MIT `RE-006-i3915-levelperp` model to
the spot layouts. Further leads came from
`RE-006-i3915-orderbook-ownership-release-dispatch`,
`RE-006-i3915-remove-counters`, `RE-007-node115-risk-spot-hold-release`
and the unwind decoder in `RE-006-i3915-children`. This packet rechecks
the observed field sources and edges against #115. Two Rust crates and
the nondefault LLVM tail merge threshold of 2 test a code generation
hypothesis. Original compiler settings and crate boundaries remain open.

The direct adapters forward to unresolved Rust helpers. A native link
would require a matching prefixed allocator, compiler ABI, initialized
values, unique access to returned user state, valid lifetimes, ownership
transfer on take and unlink, and cleanup on unwind. The entry token,
opaque world regions, non-cancellation event variants and suffix words
only constrain layout. The waiting move reads the active terms once with
automatic drop suppressed. This relies on the other fields being plain
words. The explicit forget on the slab path only sees None.

| Measure per layout in the primary replay | Target | Rust |
|---|---:|---:|
| Whole extent, bytes | 2,868 | 2,863 |
| Stack adjustment | 0x638 | 0x808 |
| Instructions reached | 548 / 556 | 553 / 561 |
| Conditional outcomes reached | 57 / 62 | 60 / 64 |
| Call sites reached | 51 / 51 | 51 / 51 |
| Static data LEAs checked | 3 / 3 | 3 / 3 |
| LSDA call-site rows | 27 | 27 |

Two clean builds agree on symbols, relocation records, synthetic placements
and unwind tables. All 51 call roles agree in order. The target waiting
row, tracker and counter (zero-based calls 9, 16 and 17) share pad +0xace.
Rust splits that group between +0xac0 and +0xac5. Synthetic faults agree
on observed cleanup. Raw CFI, LSDA, stack use and instruction order differ.
Target and source extents are compared whole without byte masks, alignment,
padding or truncation. `unplaced.bin` holds the complete low then high
STT_FUNC symbols at offsets 0 and 2,863. `synthetic.bin` places them at
0x7100000 and 0x7110000 for interpretation. The 53 references per symbol
are checked PC32, PLT32 and GOTPCREL fields with addend -4. Placement
binds inferred roles to synthetic hooks and data references. A final link
and relocation identity remain open.

`alternates.bin` contains low then high for two other builds with offsets
and raw hashes in `records.json`. Plain ThinLTO omits the LLVM override
and yields 2,832 bytes each. Substituting original quantity preserves
the main build size and passes the waiting control in both layouts. The
resting check rejects both at release with R9 equal to 300. Other
experiments varied waiting ownership, temporary scope, level borrow,
layout, codegen units and tail duplication. Direct pattern matching can
retain the 216-byte transfer but also duplicated cold cleanup calls.

The same archive recovers the 357-byte ring search raw and the 166-byte
clone after four GOT relocations. The 297-byte Row destructor differs at
eight bytes when bound recursively to 0x5953470. Calls at offsets +0x60
and +0xd0 in both target copies use 0x5b1e430. That binding reproduces both
FDEs. The direct local Row destructor in this archive is only 196 bytes.
Local Level, Event and Terms glue sizes also differ. Existing helper
coverage is excluded.

## Primary fixture evidence

`tools/x86_115.py` interprets the outer bodies and selected helpers against
synthetic state. Each outer run is capped at 1,600 instructions. The ring
search uses a 500-step bound, counter 300 and release with converter 480.
Calls are checked before transfer. The selected helpers use separate
synthetic memory with controlled map results. Other effects including
lookup, slab unlink, row formatting, growth, allocation, callbacks and
destruction are contracts. An injected fault takes the decoded pad or
propagates, with a second cleanup fault allowed to abort. This excludes
native unwinding and validity of arbitrary byte patterns as live Rust values.

[traces.tsv](traces.tsv) retains 385 distinct inputs and a common result
checked across both target and both Rust programs. Each record includes
the helper sequence excluding memcpy, outcome, journal length and growth,
event fields or digests, journal lengths seen by helpers, hold result
and counter results. Separate memcpy lengths preserve 115 differences.
The target copies 216 waiting bytes while Rust moves the first word
separately and copies 208. Both pass the same 216-byte value to the row
hook. The checks cover the preceding journal entry, linked bytes and
capacity-based deallocation.

Per program, 264 cases return true, 6 false, 82 resume, 24 propagate and
9 abort. The ring leaf was interpreted 183 times and reached 106 of 106
instructions. An inconsistent success-at-length fixture checks the wrapper
bound. The counter ran 254 times and reached 141 of 149 instructions,
excluding two ring error reporters. Eight secondary removals were requested.
Release and conversion ran 296 times and reached all 163 instructions
together. There were 255 debits including zero amounts, 20 pair bounds
reports, 12 metadata reports and 9 arithmetic overflows. Ten additional
controls per program are recorded separately in `records.json`.

Unseen target outcomes at +0x38b and +0x5c8 would contradict prior length
decisions. Falling through +0x5a5 or taking +0x98d would require a reserved
tag in returned terms. Fallthrough at +0xae2 would require a present
waiting value during slab cleanup. Six unseen instructions lie on that
cleanup branch. The remaining two are the post-allocation-error jump and
the trap following unwrap. These are coverage limits. Global unreachability
is unproven.

## Joined user, slab, counter and hold evidence

[joined.json](joined.json) records 128 further synthetic cases per program,
their two layout traces, common state, event hashes and ten changed-field
checks per layout. The joined run uses the earlier harness for user lookup,
pending deque removal, ring search, empty-queue refresh, slab unlink,
flat level removal, vector clone and active-set leaf removal. It then feeds
the observed arguments directly into the bounded counter and hold machines.
The synthetic asset is 1 in place of the earlier fixture's 10,123, selecting
an available pair in the four-row metadata table. Outer interpretation
including the earlier helper paths is bounded at 12,000 instructions.

Each program has 32 waiting and 96 resting successes. Waiting leaves book
total 50 and appends only the cancellation after the initial journal row.
Resting changes total 50 to 13, returns the slab slot, publishes an unlink
diff and appends the cancellation. The 48 resting cases with no matching
active-set entry still reach release. Across the run, 80 counter calls
request 20 secondary removals. The 128 releases yield 104 debits including
48 shortfalls and 24 absent amounts from overflow.

The ten controls change one returned field at a time on both sides after
the actual interpreted unlink. The earlier diff and total stay fixed.
At price 375 and side 0, changing remaining quantity from 37 to 41 changes
the debit from 13,875 to 15,375. Changing only original quantity from 47
to 41 keeps the debit at 13,875. At side 1 and scale 3 the corresponding
debits are 37,000 and 41,000. Returning kind 266 after unlink leaves the
saved kind 10 in use. Side and price changes test both conversion branches.

The joined run still uses contracts for relationship updates, ID lookup,
tracker, tree-level removal, row rendering, disposal, allocation, growth,
libc and the inner user, token and counter map callbacks. The counters
and ledger have isolated synthetic memories. End-to-end persistent map
behavior, complete helper closure, wrapper identity and whole-ELF
equivalence remain open. The next question is which ownership scope
preserves the whole waiting move and one shared cleanup pad while
retaining the target stack frame.
