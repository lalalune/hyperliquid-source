# RE-006 #3915 · TWAP removal before status emission

Orderbook, Linux x86-64 node #115, ELF virtual addresses, exclusive ends.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `feaa4e91e0`. MIT. Static comparison only. Identity stays open.

## Evidence

Can the [secondary-first take](../RE-006-i3915-orderbook-rebuild-secondary-take/README.md)
and [live fallback](../RE-006-twap-finish-115/README.md) be compiled as one
Rust function matching both target extents? Neither was registered at base.
The two rows are the only 779-byte FDEs equal outside the seven compiler
relocations. They share source and differ in call destinations.

| Finish callers | Take FDE | Secondary | Remove order | Prune user |
|---|---|---|---|---|
| 0x5a17dd0 and 0x5a18190 at +0x4d | 0x5a10250..0x5a1055b | 0x5a11b80 | 0x4ddfa30 | 0x4dddf70 |
| 0x5a18550 and 0x5a18840 at +0x48 | 0x5a10560..0x5a1086b | 0x5a11970 | 0x4dde450 | 0x4ddfdc0 |

The call at +0x41 takes a copied 20-byte user key and the ID. Byte 8 of
the return equal to 2 continues to tracker+0x18. Otherwise the output
starts with two zero words and the 88-byte record. The fallback looks up
the user in a tree or a deque with 56-byte rows and calls order removal
at +0x1af. A missing user or byte 0x22 equal to 2 returns tag 1 with
0xd4 at +16. A hit saves 104 bytes, checks the remaining count, prunes
only at zero and returns words 0 and 1 followed by those bytes.
Both order removal callees compare the count with 32 at +0x1cf and both
user removals do so at +0x4b, followed by unsigned set-below. The source
models demotion to an ordered deque there. Boolean niches model the two
absence tests. Payload meanings, other error variants and full tracker
layout remain inferences.

## Implementation and comparison

[take.rs](take.rs) uses only the pinned standard library. The allocator
ABI and verifier adapt MIT RE-006-i3915-borrowed-user-cancel and
RE-006-i3915-book-user-iterator. The tests use the host allocator.
A direct mutable borrow of the secondary index gave 768 bytes, reloading
capacity after binary search. Temporarily moving the secondary index into
local ownership preserved the capacity across that call and reproduced
779 bytes. This models normal returns only. If the helper panics before
restoration the projected tracker loses the detached index. No helper
unwind equivalence is claimed.

Two fresh rlib builds agree. [unplaced.bin](unplaced.bin) has 755/779
equal bytes per target, 751/751 equal outside RELA. [windows.json](windows.json)
records all differences, object symbols, addends, targets and caller bytes.
[bodies.bin](bodies.bin) contains both placed Rust bodies, 1558/1558
equal without masks. Each signed displacement is destination minus 4
minus field VA. Placements use observed #115 targets, including memcmp
GLOB_DAT and the RELATIVE slot 0x64df4a0 pointing at 0x635de30.
The allocator name is inferred. CIE 0xca6ed8 and the two 80-byte FDEs
match after placing their CIE distance and initial PC. Neither has an LSDA.
Each row rejects 779 single-byte flips, seven bad destinations including
the three sibling substitutions, truncation, missing fields, wrong kind
and wrong addend.

Search 0x57f4ac0 (455 bytes) and tree drop 0x5248950 (139 bytes)
also match after placement, already registered elsewhere. Secondary,
order removal and user pruning remain 173/522, 1027/907 and 562/579
local/target bytes respectively. The verifier checks target extents and
shared edges. There is no credit for these helpers, their transitive calls,
finish callers or data. No vtable references in the two take bodies.
Next compare the occupied-entry path of the secondary pair.

## Reproduce

Run from repository root. [offline.log](offline.log) records versions and
results. The verifier invokes rustc 1.95.0 directly with edition 2021,
rlib, 256 codegen units, opt-level 3, overflow checks, PIE, save-temps
and LLVM inline threshold 190. No external Rust dependencies or Cargo graph.

```sh
d=research/work-items/RE-006-i3915-twap-take
mkdir -p work
rustc +1.95.0 --edition 2021 --test "$d/take.rs" -o work/twap-take-tests
work/twap-take-tests --test-threads=1
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use `python3 "$d/verify.py" --write --register` then `make catalogue`
to regenerate. No captured program is run.
