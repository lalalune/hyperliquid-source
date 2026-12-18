# RE-007 #3916 · SpotClearinghouse cleanup and its user bucket

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b52080a3a9. Can the portfolio member account for the 80-byte
shortfall in the [first dispatcher's cleanup](../RE-007-risk-spot-clearinghouse-dispatch/)?
Two complete FDEs qualify as rust-core dependencies. No additional
credit for the dispatcher, previously covered helpers or first-party
text. The risk identity gate stays open.

## Reproduce

From the repository root with locked offline inputs on Linux x86-64

```sh
p=research/work-items/RE-007-risk-spot-clearinghouse-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/spot-clearinghouse-drop.log
cmp "$p/offline.log" work/spot-clearinghouse-drop.log
python3 -B "$p/register.py"
make verify catalogue-check
```

[run.sh](run.sh) sources the pinned dispatcher build up to its variant
loop. This reuses the same MIT type model, allocator, locked dependencies
and library setup. [entry.rs](entry.rs) supplies the consumer. Rust 1.95.0,
opt-level 3, 16 codegen units, checked overflow, ThinLTO import limit 75,
final linker true. Only static object and ELF analysis. The two positive
compilations retain both the inner token set iterator's next method and
a group of outer consuming iterator methods and destructors. With just
one group, each negative build produces the same 1,650-byte body with
49 fields. These controls establish sufficient build conditions in this
model. The actual private type names, users and build graph remain unknown.

## Observations

ELF virtual addresses, exclusive ends. [offline.log](offline.log) contains
the caller bytes, tool versions, compiled and target text, full frame
comparison, helper hashes and controls. [records.json](records.json) pins
both body hashes and each relocation, symbol, addend and resolved base.

* 0x197a6c0..0x197ea63 calls 0x18a7e30 at 0x197e131 and 0x197e2a6.
  Its compiled text matches the earlier packet and its placement agrees
  at all 20 symbols shared with the cleanup.
* 0x1ac8460..0x1ace15a calls the same cleanup at 0x1ac9362, 0x1acb215,
  0x1acb72d, 0x1acce72, 0x1acdc10, 0x1acdc48 and 0x1ace11f.
* 0x18a7e30..0x18a84f2 has FDE 0x10933fc and LSDA 0x1a9d04.
  CIE, CFA program, personality, 23 call-site rows, types and filters
  agree. At +0x49d and +0x4db the normal path calls 0x2500da0 and
  0x2481490. The +0x6a0 cleanup passes the same +0x590 member to
  0x18a6950. The +0x4f8 tail jump and +0x6af call reach 0x18796c0
  for the +0x3b8 member.

The model identifies +0x590 as PortfolioMarginReturns and +0x3b8 as
SettledOutcomeHistory. It associates 0x2500da0 with the deque and
0x2481490 with the consuming tree iterator. Their child bodies remain
different in this build. The 202-byte 0x18a6950 helper agrees outside
its fields. It also refers to 0x2500da0 and 0x2481490.

## Comparison and gaps

[verify.py](verify.py) uses the dispatcher's comparison functions.
1,554/1,730 bytes agree raw and all 1,534 outside 49 four-byte RELAs
agree. All 1,730 agree with S+A-P placement at observed destinations.
There are 29 PLT32, 18 GOTPCREL and two PC32 operands, 28 distinct
bindings and no other mask. The replay checks zero placeholders, both
boundary shifts, each low-bit mutation, every addend and 296 further
changes to destinations, placeholders, offsets, kinds, widths and counts.
Only generated symbol IDs may vary across runs, preserving alias groups.

The three GOT entries resolve to 0x635de30, 0x1680cab and 0x1681da0.
The two PC32 references select 0x64459b0 and 0x6445938. Both point to
0x43b901. The object and target hashbrown 0.15.2 raw/mod.rs suffixes,
lines and columns agree (2489/9 and 169/43). The object path has 75
bytes and the target path has 69. Full data placement remains open.

In the dispatcher build 11/22 direct definitions agree outside their fields with 49 consistent
shared references. Length misses remain at 0x189e820, 0x22fa010,
0x247a9b0, 0x24ac010, 0x244dbc0, 0x2500da0 and 0x18796c0. Equal-length
misses at 0x2470e10, 0x24465c0, 0x2447f90 and 0x2481490 retain their
difference offsets in the log. No claim of transitive call, vtable,
whole-link or runtime equivalence.

## User bucket at 0x22fa010

The loop and its cleanup each advance by 0x70 before calling the same
function at 0x18a7ecd and 0x18a845d. The caller relocation names
`indexmap::Bucket<User, SpotUserState>`. Its in-build callee is only
154 bytes. [user.rs](user.rs) retains the value destructor separately
with one codegen unit, the balance tree iterator and the daily tree
destructor. The same flags without that last root yield 213 bytes.
The matching build demonstrates that the value alone suffices to
explain the drop. It does not identify all fields of the bucket.

The 266-byte extent 0x22fa010..0x22fa11a uses 32-byte balance rows.
At +0x96 it calls 0x2441210. The second map starts at +0x20 and
its ring release multiplies capacity by 24. Its tree path tail-jumps
to 0x2470e10 at +0xcb. Unwinding reaches 0x230cff0 at +0xf7.
FDE 0x10effd4 and LSDA 0x20c6a8 have four call-site rows. All frame
checks agree. Both user builds produce the same text and fields.
241 bytes agree raw, all 238 outside the four PLT32 and three GOTPCREL
fields agree and all 266 agree after target-derived placement. Both
shifts, every byte mutation and 44 field mutations are rejected.
0x230cff0 agrees outside its fields. 0x2441210 is 922 vs 938 bytes.
The two 849-byte bodies at 0x2470e10 differ outside their fields.
The latter address is also called directly by the outer cleanup.
Both helper discrepancies remain open.

A next target is the 1,908-byte
SpotMeta drop at 0x189e820, currently 1,572 bytes in this variant.
