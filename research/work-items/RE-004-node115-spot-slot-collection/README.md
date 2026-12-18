# RE-004 #3908 — Which IDs enter the spot order iterator?

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `357505f8eb`. All addresses are ELF VAs with exclusive ends.
Static only. The new MIT Rust probe uses the spot iterator model in
[the preceding packet](../RE-004-node115-spot-iterator-compiled/README.md).
It supplies the compiled collector missing from that comparison and from the
[exchange cancellation analysis](../RE-010-node115-exchange-spot-preprocess/README.md).

## Evidence

| Function | Target bytes | Rust bytes | Raw equal | Outside relocation fields |
| --- | ---: | ---: | ---: | ---: |
| `0x22bb2f0..0x22bb871` snapshot | 1,409 | 1,409 | 1,355 | 1,353/1,353 |
| `0x23e0c90..0x23e0ee9` converter | 601 | 580 | unaligned | unaligned |

The first row is one complete FDE, 357 instructions. It contains the
book-specific predicate, slab layout and order ID projection inlined into
BTreeSet::from_iter. The assets allocation follows the spot_meta.rs:590
iterator at 0x22b3d40 through its call at 0x22b3e0e. This allocation
does not imply exclusive ownership of the shared routine. Direct E8
calls to the collector occur at 0x23e0c01, 0x23e0e61, 0x23e38ba and
0x23f657d. The checker decodes each caller's FDE to validate the call.
The full .text scan found one match for the collector outside the 14
compiler relocation fields. There is no second credit for its other callers.

The converter chooses a tree when book+0xe8 holds signed minimum.
Otherwise it calls 0x24c6ea0, checks the index and wraps at capacity
with a conditional subtraction. The row stride is 112 and value offset
24. At 0x23e0df4 it loads the tree root at value+0x40. The next
two qwords are at +0x48 and +0x50. At 0x23e0e4f the pointer to
book+0x80 goes to stack+0x90, or +0x48 from the iterator pointer
passed at 0x23e0e5c. The collector loads that exact capture into r13.
These observations support a tree of slab indices per user.

Both phases apply the following tests. Indices compare unsigned against
the captured length at +16. Slots that pass index into the pointer at +8
with stride 0x110. The dword at +0 must differ from 2 and byte +0xc0
must differ from 1. The loaded qword at +0xf0 is the collected value.

| Phase | Limit check | Stride | State | Exclusion | ID load |
| --- | --- | --- | --- | --- | --- |
| Find first | 0x22bb494 | 0x22bb4bd | 0x22bb4c4 | 0x22bb4d1 | 0x22bb522 |
| Extend | 0x22bb694 | 0x22bb6a2 | 0x22bb6a9 | 0x22bb6b6 | 0x22bb6c3 |

The first accepted ID causes a 32-byte allocation. Exhaustion before
that path zeroes the result root and length. At 0x22bb6ed a full buffer
requests one additional eight-byte element with alignment eight. The
sort compares unsigned and switches to driftsort at 21 elements. The
sorted sequence reaches 0x243c310. The Rust model interprets these as
unique unsigned order IDs, with state 2 vacant and byte 1 reduce-only.
The latter name relies on the exchange analysis. A byte of 2 is a
synthetic distinction between equality and truthiness. Valid input
domains and original Rust type names remain inferred. Owner validation
occurs later in the poll.

## Reproduce

From the repository root with the pinned Linux Rust 1.95.0 toolchain,
vendored sources, Python, pyelftools and Capstone as in offline.log, run

```sh
p=research/work-items/RE-004-node115-spot-slot-collection
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x22bb2f0 --stop-address=0x22bb871 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x23e0c90 --stop-address=0x23e0ee9 artifacts/node/115/hl-node
```

The script builds tikv-jemallocator 0.6.0 from the existing spot-signal
harness lockfile twice under work/. rustc compiles sort.rs as an rlib
and probe.rs with three codegen units, ThinLTO, overflow checks and
opt-level 3. Inline, hint and cold thresholds are 225, 480 and 0.
These are experimental compilation choices. Sharing the u64 sort
across crates produces the GOT call. Retaining reserve for both byte
and qword vectors preserves the size and alignment arguments. In a
single-crate four-unit trial with constant reserve layout, the source
measured 1,394 bytes and called sort directly. No recovered Cargo
workspace or exact original build flags are claimed.

For a fresh registration only, the existing assets driver accepts

```sh
python3 -B -c 'import runpy,sys; sys.path.insert(0,sys.argv[1]); import census; runpy.run_path(str(census.SIBLING/"register.py"))' "$p"
make catalogue
make verify catalogue-check
```

## Implementation and comparison

bodies.bin contains the complete unlinked collector. census.json gives
hashes, raw differences, internal branches, call sites, source RELA
and checked targets. All 14 fields are four-byte PC32, PLT32 or
GOTPCREL operands with addend -4. Substitution of the independently
specified destinations reproduces the target. The 80-byte FDEs have
equal range and CFI, the CIE programs agree outside the personality
reference, and the 48 LSDA bytes agree. Pointer placement and the
personality implementation remain outside this comparison.

The malloc and sdallocx slots resolve to 0x6355830 and 0x635de30.
The growth and bulk builder calls go to 0x231e050 and 0x243c310.
The driftsort slot resolves to 0x4f3b740. Unwrap and allocation error
slots resolve to 0x1680c10 and 0x141e264. Navigation Locations have
the same path length and line/column pairs 534/47 and 161/36. The
checker validates the target path and the numeric source fields.
The unwind PLT entry at 0x63f0a50 points to 0x64ee178. No vtable
dispatch was observed. Helper bodies, source path pointers, symbol
identity and final linkage receive no credit here.

Two clean builds agree on all three probe objects. Tests cover wrapped
and tree lookup, missing owners, empty and excluded sets, stale indices,
duplicates, sign-bit ordering, growth, internal nodes, lengths 20 and
21, and owner revalidation. The probe uses a linear lookup for the
multi-entry index. The tests execute only independent Rust. The
comparison checks one low-bit mutation at every target byte. context.py
also rejects ten independent operand mutations without using the body
hash. The expected ValueError at the end of offline.log comes from a
rebuild changing the exclusion byte to zero.

## Results and limitations

One qualified snapshot, zero raw-identical bodies and one unequal
converter. context.json retains that full Rust converter, fields and
both hashes. It calls the exact compared collector. Its tree setup
loads two qwords together after the null test and has different return
stores. No masks or aligned-byte credit apply to that row. The converter
shape scan ignores only its three decoded relative operands. The
601-byte FDE at 0x23e0a30 has the same resolved destinations. Two
further shape hits outside this lane are recorded without attribution.
No converter, twin, outer iterator, dependency or acceptance gate is
added by this result. Next isolate the converter's tree initialization
and shared result tag store, then compare its full CFI.
