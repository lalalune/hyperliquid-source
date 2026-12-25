# RE-004 #3908 — Which spot orders survive the nested iterator?

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `fb2284280c`. All intervals use ELF VAs and exclusive ends.
New analysis and Rust probe under MIT. Static only. The captured ELF is read as data.

## Evidence

The prior [RE-001 packet](../RE-001-node115-spot-iterator-inner-rollover/README.md)
established the order of polls and the cursor update. Its full GNU/LLVM exports
cover the same digest. This packet adds an independent compiled comparison, resolves
the two register calls, and traces the order filter inside the poll.

| Complete FDE | Bytes | Instructions | Raw equal | Relocations | Differences outside fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x22b3d40..0x22b3eff` outer next | 447 | 96 | 412 | 10 | 0 |
| `0x2315e80..0x2316480` inner poll | 1,536 | 337 | 1,464 | 21 | 0 |
| `0x2313440..0x2313526` inner drop glue | 230 | 67 | 203 | 8 | 0 |

The first two rows supply 1,983 assets bytes, 1,876 equal raw. Both
include spot-specific closure logic. The outer has the bounds diagnostic
at `l1/src/spot_meta.rs:590:25` (Location `0x642d210`). Its only two
direct callers found in .text at `0x235972c` and `0x23597cc` belong to
one FDE. All three direct calls of the poll are in the outer at
`0x22b3d5e`, `0x22b3e79` and `0x22b3eb0`. The poll specializes
core's and_then_or_clear with the owned-order predicate and opposite-side
token selection below. The third row is dependent Rust drop glue. Its ten
direct callers include both compared bodies. No credit for that row, no
indirect-caller completeness claim and no gate change.

On a zero first byte from `0x2315e80`, next consumes a 16-byte descriptor before
checking its index against the metadata length. It takes the first two qwords
of a 32-byte row, calls `0x23e0c90` with the second descriptor word and copied
20-byte address, then installs a new inner iterator. Register r14 is loaded at
`0x22b3d82` from the memcpy GLOB_DAT slot `0x64df508` (dynamic symbol 7).
Its only explicit write through the second call is that load. The intervening
calls preserve r14 by the x86-64 System V ABI. Both calls at `0x22b3e51` and
`0x22b3e6e` copy 336 bytes. The landing pad at `0x22b3ed7` also installs the
replacement if dropping the previous iterator unwinds. All five tree-drain
references in the destructor go to `0x2444c50`, already independently identified
by `node115-w20-sysroot-mono-2444c50`. No repeated credit.

### Observations inside the poll

At `0x2316039` the poll reads inner+0xd0, clears it to 2 on the take path,
then promotes the saved 104-byte slot to the front. The checks at
`0x2315f1b`, `0x231611b` and `0x23162c1` have the same order predicates.
`poll_checks` checks 49, 49 and 48 non-NOP instructions respectively plus
the specified state and result stores. The shared lookup uses a 24-byte entry
with key at +8 and slab index at +16. The singleton path compares the key
directly. For larger maps it multiplies by `0xf1357aea2e62a9c5` modulo 2^64,
rotates left 20 and calls `0x26f5c10`. An invalid returned map index reaches
a bounds panic with Location `0x644ac08`, indexmap/src/map.rs line 762
column 26. See the [orderbook setter](../RE-006-i3915-orderbook-orig-size/README.md)
for the separate build of the map probe. These calls add no helper credit. An out-of-range slab index instead skips the order.

All three copies select a 0x110-byte record, skip dword 2 at offset zero and
test the 20 bytes at +0xf8 against the captured owner. The byte at +0xd2 XOR 1
selects one of two qwords at inner+0x138 for comparison with inner+0x148.
Success at `0x23163a7` returns qwords 1, inner+0x150 and order+0xf0.
Exhaustion reaches a drop at `0x23163ed`, tag 3 at inner+0 and a zero result tag.
The Rust model interprets these as side, token pair, requested token, pair
index and order ID. These names and the valid boolean domain are inferences.
The probe does not assign public meaning to side 0 versus 1.

## Reproduce

Run from the repository root. The probe uses only the Rust 1.95.0 sysroot,
without a Cargo graph. The checker uses the adjacent perp trigger packet's
ELF and comparison routines. All temporary object files stay under work/.
The command in offline.log is `bash "$p/check.sh"` with p as below.

```sh
p=research/work-items/RE-004-node115-spot-iterator-compiled
bash "$p/check.sh"
python3 -B -m unittest discover -s tests -p 'test_node115_spot_iterator_inner_rollover.py' -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2315e80 --stop-address=0x2316480 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x23e0c90 --stop-address=0x23e0ee9 artifacts/node/115/hl-node
```

`check.sh --generate` regenerates bodies.bin and census.json. For registration,
reuse the existing assets registration driver with this packet's census module.
It invokes register_census_delta and the repository sharder, preserving other
windows. Re-run the catalogue afterwards.

```sh
python3 -B -c 'import runpy,sys; sys.path.insert(0,sys.argv[1]); import census; runpy.run_path(str(census.SIBLING/"register.py"))' "$p"
make catalogue
make verify catalogue-check
```

## Implementation and comparison

`probe.rs` uses flat_map over descriptors and flatten over an optional
BTreeSet iterator with a filter_map. Separate filter and map adapters
select the token and construct the result. This reproduces the observed sizes, tag
checks and cleanup. It cannot uniquely determine source types. Both clean
ThinLTO builds use four codegen units, opt-level 3 and overflow checks. All four
probe object files compare equal between runs. LLVM's inline threshold is 225 and inlinehint threshold
480. These are probe choices, not recovered compiler options. At default
thresholds the earlier single-slot model built the outer and destructor,
but only a 548-byte poll. A simpler scratch version with opaque item helpers produced
444 bytes by default and 447 with static-likely-prob=90.

`bodies.bin` holds the three raw STT_FUNC bodies in table order, including
unapplied fields. `census.json` records each compiler relocation, raw hash,
branch, destination, CIE, FDE and LSDA. Only actual four-byte PC32, PLT32
and GOTPCREL operands with addend -4 are eligible. Placement checks each
destination by role and recomputes the displacement from its target VA.
CFI instructions, FDE ranges and LSDA bytes agree after accounting for
four extra trailing DW_CFA_nop bytes in the outer object FDE (88 versus
84 bytes). Both raw FDEs are saved with independent lengths. The checker
requires precisely this padding difference. The LSDA comparisons cover
24, 52 and 44 bytes in table order. The checker separates
CIE personality and FDE pointer fields from the compared programs. This does
not establish personality implementation identity. The probe's bounds Locations differ from the target's. No vtable reference occurs in these
bodies. No assertion of complete data, linker, runtime or whole-ELF identity.

The tests check sizes, field offsets, current-before-next ordering, empty
rows, absent owners, equal-to-length and maximum indices, post-panic cursor
position, invalid slab entries, owner mismatch and both side values. All 2,213
single-byte low-bit changes fail placement and seven changed poll operands
fail the independent checks. The last three lines of offline.log are expected
negative controls. A three-qword metadata stride fails the outer extent check.
Removing side inversion fails the Rust order-filter test. Fusing the last
two adapters into filter_map still produces 1,536 bytes but leaves 23
differences outside relocation fields. The key and result pointer trade
stack offsets 0x18 and 0x20 and the success path uses other registers. Rust fixtures alone
cannot validate the target.

## Remaining work

The converter has an observed tree path and a separate circular-buffer path
at `0x23e0d8b`. Only the tree case is modeled. The address borrow and hash are
kept opaque with black_box, and the probe uses a linear lookup on valid unique
keys. The converter is 427 versus 601 bytes, the tree drain 751 versus 834
and the map probe 93 versus 244 in this build. The hash lookup assumes
well-formed unique keys and does not model corrupt table behavior.
Next reconstruct the owner-to-order-ID converter's circular-buffer
lookup and compare both branches at `0x23e0c90`. The component denominator,
remaining helpers and global placement remain open.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x22b3d40; the harness had that code in `probe.rs`.
It is now `spot_meta::spot` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
census.json records the Location: it was (probe.rs, 94, 24) and is now (l1/src/spot_meta.rs, 590, 25), the values node 115 holds. The helper takes &Vec<T>: indexing a Vec reports the column of the bracket, indexing a slice the start of the expression (a slice parameter gave 590:6). The wrong-stride, reversed-side and fused controls copy l1/ next to their edited sources. bodies.bin is byte-identical; census.json was regenerated with check.sh --generate (Location values and one anonymous symbol index); the object digests in offline.log change with the Location bytes. rustfmt --check passes.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
