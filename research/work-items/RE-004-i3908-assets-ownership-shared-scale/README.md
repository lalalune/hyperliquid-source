# RE-004 #3908: shared divisor data, distinct conversion adapters

Component: assets; cross-component callers retained as callers, not newly owned
assets functions. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
New independently authored code is MIT. No gate or whole-function identity claim.

## Missing proof resolved

The 2048-byte table at ELF VA `0x643528` is shared by two different
conversion adapters. Its complete 256 entries match successive binary64
multiplication by ten. This is one of ten byte-identical copies in `.rodata`,
not evidence that all consumers have the same source owner or admissible indices.
A complete GNU objdump scan finds exactly two direct references to this base.
This denominator excludes interior references, computed addresses and indirect
pointers; it is not a whole-program use count.

| Reference | Enclosing unwind range | Selected index domain | Result destination |
| --- | --- | --- | --- |
| `0x2ed616d` | `[0x2ed5b30,0x2ed62d8)` | `6 - decimals`, decimals must be less than 7 | output `+0x48` |
| `0x2f0f688` | `[0x2f0f3b0,0x2f0f93a)` | checked byte difference, quote-zero token `+0x49` minus selected base token `+0x48` | stack `+0x50`, presence at `+8` |

The first adapter validates the local perpetual row, loads its byte at `+0x1d`
with 32-byte stride, rejects values >=7 and divides an unsigned integer
converted to double by table[6-decimals]. The output store is at `0x2ed61cf`.
Thus only entries 0..6 are used on this selected path despite a 256-entry table.
The same FDE references both `perp_meta.rs` and `clearinghouse/oracle/oracle.rs`
panic Locations. Attributing the entire caller to assets from its divisor or
its inlined metadata check would discard this mixed evidence.

The second adapter's selected region begins at `0x2f0f5cc` after earlier
calculations (whose validity remains a premise). RSI holds the token index;
R12 retains the fourth argument, the spot metadata pointer. Token zero branches
to presence 1 and binary64 `1.0`, without doing this region's spot search.
This does **not** mean the whole function avoids earlier metadata checks.
For a nonzero token, it reads its token row (stride `0x158`), then the spot
index list at `+0x58`/`+0x60`. Exhaustion writes presence 0. Each candidate
is bounds-checked, selects a 32-byte pair, and is skipped unless its quote
qword at `+8` is zero. The first matching pair supplies its base token index,
which is independently bounds-checked. The quote decimal byte comes from
**token row zero**, not from the token whose spot list is being searched.
The base byte comes from that pair's base row. Byte subtraction branches on
borrow to `0x2f0f92d`; equality succeeds with index zero. No <=6 or <=19
restriction intervenes. The numerator comes from the join-selected element
R13+0x10. Presence 1 and the divided value are staged before the downstream
rate helper call at `0x2f0f6cc`. This packet stops at that staging boundary.

## Evidence and overlap

`observations.json` records complete body hashes, FDE/CIE/LSDA addresses,
all ten table addresses, table hash and six relocated panic Locations.
`selected.asm` preserves only relevant original instruction bytes, including
bounds, loop, underflow, zero/absent branches and the perpetual result store.
Coordinates are ELF VAs; these .text file offsets are VA minus `0x1000`;
the table's file offset equals VA. Both FDEs decode completely from their
unwind starts; selected claims concern the listed CFG slices only.
`xref-scan.txt` retains original GNU output for the two base references.
No normalization masks are applied.

Prior packets consulted: `RE-004-node115-spot-price-divisor-table` established
recurrence at two other tables; `RE-004-node115-assets-mapped-inventory`
separated caller-inliners from owned code; `RE-006-node115-join-callee`
established the second caller's join element and downstream rate-call argument;
`RE-001-node115-loc-edge-2ed628d` and `RE-001-node115-loc-edge-2f0f920`
established individual diagnostic edges. None established this shared table's
two index domains and the intervening token-zero/list-search conversion adapter.
The catalogue has no inferred address seeds; its path ownership is a lead,
not additional proof. No prior packet or shared registry is edited.

## Reproduce and comparisons

Run from the assigned repository root, with Python, capstone, pyelftools,
GNU binutils and pinned rustc 1.95 available:

```sh
p=research/work-items/RE-004-i3908-assets-ownership-shared-scale
PYTHONDONTWRITEBYTECODE=1 python3 "$p/check.py" --scan
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`check.py` authenticates the ELF, checks decoded branch/operand assertions,
resolves table references and relocated Locations, and independently parses
actual FDE extents using the repository parser. The full direct-reference
scan is optional only to save replay time; use `--scan` to repeat its count.
`--record` is the explicit evidence-regeneration mode.

Independent Rust `domains.rs` is built sequentially at opt levels 0 and 3,
with no dependencies, Cargo graph or link to captured code. Both outputs
are compared byte-for-byte with target table bytes and mathematical projections
of the statically checked conditions: all 256 perpetual decimal bytes,
all 65,536 quote/base byte pairs, and 1,792 unsigned-to-double divisions
(7 numerators including zero, 2^53 neighbors, 2^63 and u64::MAX, times all
256 divisors). This is a logical domain/table comparison, **not execution
of the target or differential validation of complete adapters**. It assumes
ordinary nearest-even binary64 operations. Rust receives no expected bytes.

Four in-memory corruptions bypass the outer ELF digest and must still fail
inner checks: perpetual bound, spot borrow branch, table entry 25 and the
spot table displacement. Boundary cases include decimals 6/7, differences
0/255 and underflow. The Rust result digest is in `observations.json`.

## Verification and remaining gaps

`verification.log` records tools and focused results. `make doctor verify`
and `make reproduce` completed; verbose logs are under ignored `work/`.
Full test-suite/catalogue work is assigned to the coordinator. No captured
execution, emulation, external service, registration, networking beyond
origin fetch/pull, or source-byte transplantation was used.

Original struct names, full caller ownership, upstream metadata admission,
all helper bodies, unwind behavior, allocation/drop effects and the final
business use of the second staged optional value remain open. A 256-byte
index domain does not prove all such metadata are admitted on-chain.
Data/call closure and whole-ELF identity are not claimed. Next trace the
presence/value staged at `rsp+8`/`rsp+0x50` through the second caller's
post-rate-helper output construction, with its optional branches preserved.

Precommit limitation: `timeout 45 git fetch origin main` exited **124** with
no diagnostic output. Cached `origin/main` still names the stated base.
The offline evidence is tested, but latest-remote overlap cannot be certified;
the coordinator must perform that check before integration. No push was made.
