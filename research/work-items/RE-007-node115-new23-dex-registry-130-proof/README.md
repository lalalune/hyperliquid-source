# RE-007 #3920 • #115 refresh lookup through the deque search

Tested parent 989d665b6bf56d0d1cff0bdaa12b744fb720b766, Linux x86-64.
Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. From the repository root run

    d=research/work-items/RE-007-node115-new23-dex-registry-130-proof
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    python3 "$d/replay.py" >work/130-replay.log && cmp "$d/offline.log" work/130-replay.log

## Change and scope

The existing RE-007-i3916-dex-registry-book-refresh packet binds b/src/refresh.rs
by SHA-256 d3d4fa22e027da4b0e59e0f2f127f5b7c557ebef32d4aabf43a28c0bf2c122f9.
Editing it directly failed make verify against that manifest. Preserve that
baseline. Under src/node115-dex-registry-book-refresh the source change is
checked-lookup.patch (SHA-256 b8c69f9379c3770ccc8ccb82d2940ed28c413ff88265e8f7b20df7a9cc36773f)
and lookup_tests.rs (aec8ef9528ebf54976bf9a134bcb25adff88cb0d742ef0326b186fcba439d4c8).
Replay stages the actual locked workspace twice in work/new23-130, applying
the patch only on the second build. Default checkout builds remain indexed.
The coordinator can integrate this patch when refreshing the older manifest.

main.rs supplies the driver and tikv-jemallocator 0.6.0 global allocator,
the only direct dependency. refresh.rs implements both collections and
models the update. RE-004-node115-book-amount-extend previously matched
the fold separately using checked deque access. Here the same behavior is
connected to the actual refresh iterator and its nested collector. The new
proof follows three exact ELF symbol references from State::refresh in one
ThinLTO build and checks corresponding direct call destinations in #115.
No synthetic graph or operand insertion. Uses the earlier wrapper verifier's
ELF reader, rustc 1.95.0, Cargo release locked offline, two jobs, v0 symbols,
save-temps, opt 3, overflow checks, ThinLTO and 16 CGUs. Capstone 5.0.7.

## Observations

The authenticated .eh_frame records and full linear decodes give the
following results. The caller at 0x2bf2ed0 (23556 bytes) has one direct call
to the wrapper at 0x2bf3401. The seeds list is empty. RE-001 function owners
treat the caller and wrapper as dex-registry leads. The newer L1 membership
table leaves 0x2bf2ed0 and 0x2d193f0 open. Neither has a window starting
there in byte-coverage.json. Both are outside this comparison.

| #115 start | bytes | raw different | direct edge site to next row |
|---|---:|---:|---|
| 0x274f9d0 | 450 | 22 | 0x274fa25 |
| 0x3d6f260 | 259 | 24 | 0x3d6f307 |
| 0x37bfc90 | 518 | 27 | 0x37bfdd8 |
| 0x45547e0 | 289 | 0 | leaf |

The indexed fold has 551 bytes, 292 unequal aligned prefix bytes, 33
excess bytes and 11 relocations including expect_failed. The checked fold
has 518 bytes and 7 relocations. Other three object bodies stay identical.
At 0x37bfde1 eax is zeroed. After comparing rdx against deque length
[r15+0x108], jae at 0x37bfdf0 reaches the common append at 0x37bfce6
with zero. For an in-range hit the wrapped slot supplies the value.
This supports get followed by Option propagation. A correct binary search
already returns an in-range hit, so this is a compiler-visible distinction,
with no claim that valid inputs can trigger a bad index.

offline.log contains object hex and RELA offset, type, addend, symbol,
decoded native destination and GOT pointee when available. Crate hashes,
ThinLTO suffixes and anonymous labels are normalized only for display.
Only four bytes per ELF PC32 (2), PLT32 (4) or GOTPCREL (9) field are
excluded. 73 raw differences in 76 field bytes, zero elsewhere. The
16-byte factor table agrees. Both overflow Locations differ (refresh.rs
83:9 versus l1/src/asset/pdi.rs 32:14). GOT helper identities, unwind
metadata equivalence, final placement, mark semantics, the 0x2cfc8c0
collection and 0x2d193f0 update remain unproved by this build. The book
value meaning is inferred. All four ranges and 0x2cfc8c0 are already
registered. No new windows, ownership, gate or whole-node credit.

## Checks

Replay compiles the patched Rust module with rustc --test -O -C
overflow-checks=yes. Tests cover a physically split deque, hits and misses
versus the tree, last representable key, addition and multiplication
overflow and an empty range. Controls reject a truncated compiled fold
and deletion of the actual search relocation. The original indexed build
is the source control. Repeated replay logs compared equal.

make doctor passed. make verify passed binary/import checks then stopped
on an unrelated packet digest mismatch in src/node115-frame-stream/src/lib.rs
on the tested parent. An earlier checkout also failed on
src/node115-agent-erase-state/nonce.rs. The original wrapper's
python3 research/work-items/RE-007-i3916-dex-registry-book-refresh/verify.py
passed (2 FDEs, 6 controls). Full suite and remote PR review are outside this
offline submission.
