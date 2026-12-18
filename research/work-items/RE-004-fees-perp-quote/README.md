# RE-004 #3913 · Perpetual fill quote and three discounts

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 452ac0d3a9 with the accompanying register-referrer and rate-tuple
harnesses. All addresses below are ELF VAs. Static analysis only.

Can the complete quote, including the builder branch and the 136-byte
return value, use **one indexed 224-byte user row** for all three
discounts while preserving the earlier individual matches?

## Evidence

Change types: non-ui

Proof of change: [object extracts](bodies.bin), [target bytes, xrefs,
unwind fields, relocation records and symbol paths](census.json) and
[the independent quote](quote.rs). The [netting](../RE-010-node115-netting-fees/)
and [fill](../RE-010-node115-exchange-perp-fill-fees/) packets give
instruction-level expectations. This build shares the user type and map,
including the two volume representations, across the quote and the
previously separate [staking](../RE-004-node115-stake-delta/) and
[referral](../RE-004-node115-referral-volume/) implementations.

Test results: [Two compilations](offline.log) agree on all seven records.
The quote is an extent mismatch. Three supporting functions agree after
binding 17 fields, with 1,368 of 1,432 bytes equal raw. They already have
separate comparisons. No helper or twin credit, no gate change.

Runtime logs: [Ten offline Rust tests and three rejected source
mutations](tests.log). Only the independent test executable runs.

### Observations

The .eh_frame record at 0x124341c covers [0x3c15ba0,0x3c16675).
A .text E8 scan and decoding from the caller FDE starts find calls at
0x4485d69 and 0x4488080. The quote has 15 call instructions. Its two
direct lookups at 0x3c15c68 and 0x3c162df reach 0x4716f00. Both user
and tracker have rate lanes. The active row uses +8/+16 and a nonzero
dword at +0x70 selects an additional pair at +0x50/+0x58.
0x3c15db3 and 0x3c16224 use slot 0x64e6da8. Slots 0x64e9638 and
0x64e9640 at 0x3c160c5 and 0x3c16362 reach different staking routines.

The builder amount at +0x18 is divided by 100,000 (0x459510) before
multiplication by the signed-range notional. A carry on the addition
at 0x3c15fb4 reaches the returning report via 0x64e4ea8. The copy path
scales the share count by 32. The positive integer branch at 0x3c16293
subtracts the reward from the fee and adds it to the builder payment.
Zero reaches the referrer lookup, even with a builder. The output stores
at +0x60 through +0x80 follow the optional records. The high-bit notional
branch reaches 0x3c1660d. The source uses checked conversion there.

### Inferences and controls

[build.sh](build.sh) brings the existing MIT methods into the temporary
crate, redirects them to the same IndexMap and converts the eligibility
test to presence of the optional address. The original ledger iterator
is visible to the shared tracker. Only the public methods used by the
quote are selected by their tracker symbol. No source outside the packet
is edited. The names, unused words, Rust option representations and
32-byte share contents are projections. Address hashing uses the 20
bytes directly. The short-lived copies passed by address model the
stack copies in the target. The verifier resolves the memcpy and
_Unwind_Resume imports and four panic/report Locations. These point to
l1/src/qtys/mod.rs lines 833 and 847 and impl_ntl.rs lines 70 and 682.
It checks the 43-byte unwrap message as well.

[checks.rs](checks.rs) checks field offsets and the complete result on
1,536 archived no-builder inputs, replayed with a deque and again with
a tree. These are prior static instruction fixtures. The tree replay
checks the same logical inputs under a second representation.
The fill packet's records.json cases 1 and 2 distinguish a builder
payment of 1,492 from a referral of 492. Both first-side splits are
[0, 3445]. The 4,445 in the pair total includes the other side's 1,000.
The trial contributes 437. Additional checks cover a copied allocation,
nonzero mode, zero rounded reward, signed and unsigned limits, nonfinite
conversion and panic above the signed limit. Altering the divisor,
reward priority or cross lane fails the corresponding test.

### Comparison and limits

| Start | Compiled / target bytes | Result |
| --- | ---: | --- |
| 0x3c15ba0 | 2757 / 2773 | unequal, 67 object fields |
| 0x3c17390 | 512 / 512 | 497 raw, 4 bound |
| 0x3c154d0 | 818 / 818 | 769 raw, 13 bound |
| 0x3c15810 | 903 / 899 | unequal |
| 0x4561f70 | 102 / 102 | raw equal, including the ring wrapper body |
| 0x4716f00 | 746 / 211 | unequal IndexMap::get |
| 0x37c6220 | 520 / 552 | unequal BTreeMap iterator |

The comparison uses only observed PC32, PLT32 and GOTPCREL fields with
addend -4. For equal extents it binds to the recorded destinations,
compares the referenced numerical constants and CIE/FDE instructions,
and rejects a low-bit change at each placed byte. The .text destinations
are constraints. In particular, the object reaches get and next via
five-byte forwarders. The verifier follows both E9 relocations to the
actual compiled implementations. The target calls those functions
directly. The table distinguishes this build from the separately
registered library builds. No aligned comparison of unequal extents.

The quote stack reservation is 0x108 versus 0x148. Its exception table
is 36 versus 40 bytes. The object uses the Rust allocator interface
and a local overflow diagnostic. Allocation, panic and report backends,
Location data, complete unwind and link placement remain open. No
vtable edge was identified in the quote. With two units and only the
iterator and diagnostic excerpts, the quote was 2,755 bytes but the
discount bodies grew to 672, 1,008 and 1,091. With the full modules,
an early computation of the user's tier grew the referrer fraction to
933 bytes. The [allocator control](allocator.log) uses the locked registration
dependencies with jemalloc and ThinLTO. It gives 2,729 bytes (0xaa9).
Next isolate why the final max in the referrer fraction needs an
extra register move and which by-value copies survive ThinLTO.

## Reproduce

Run at repository root with Python 3.12, Capstone 5.0.7, pyelftools,
rustc 1.95.0 and the locked indexmap 2.10.0 library from the registration
packet. Use fresh work/referrer-build and work/perp-quote directories.
The build uses three codegen units, opt-level 3, overflow checks and
path remapping so that compiler-local names agree between builds.

```sh
p=research/work-items/RE-004-fees-perp-quote
bash research/work-items/RE-004-fees-register-referrer/build.sh
bash "$p/build.sh"
bash "$p/allocator.sh" | diff -u "$p/allocator.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
bash "$p/test.sh" | diff -u "$p/tests.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use census.py --write to regenerate the binary extracts and census.
