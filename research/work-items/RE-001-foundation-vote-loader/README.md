# RE-001 #3906 · How does the 304-byte vote row enter the tree?

Foundation allocation, rust-alloc dependency. Linux x86-64 hl-node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d906e7bb00. Static comparison of one complete loader.

## Observations

Addresses are ELF VAs with exclusive ends. The [wide vote
builder](../RE-001-node115-wide-vote-builders-2d9a9f0/) at 0x2dacaf0
already has a qualified 402-byte FromIterator helper at 0x23a0ce0.
Its instruction at 0x23a0daf (e8 4c d7 98 ff) is the sole direct
call or tail jump found to the FDE [0x1d2e500,0x1d2ed4e) by scanning
.text E8/E9 candidates and checking caller instruction boundaries.
The checker verifies that helper's target hash against the prior packet.

At 0x1d2e5f7 the copy size is 336. At 0x1d2e720 the loader asks
0x2672ee0 for the next pair. The return buffer starts at rsp+0x318.
The test at 0x1d2e72f checks the first word at +176 for signed minimum.
At 0x1d2e68f the key slot has stride 176 and base node+0x580.
The value slot uses a seven-bit shift at 0x1d2e6af and starts at
the node base. The length at +0xd1a is compared with 11. Leaf and
internal allocation requests are 0xd20 and 0xd80 bytes. At 0x1d2ec04
the loader calls 0x1cbf350 when the right child has fewer than five entries.

After 0x2823750 at 0x1d2eb1c the pending value word is tested against
signed minimum plus two. Cleanup passes the row at iterator+32 to
0x1c5f5f0 and its value at iterator+208 to 0x1c5e710. The exceptional
path through 0x1c5ad50 reaches the same drops, including both the
tail jump at 0x1c5ad91 and the unwind call at 0x1c5ad9c.

## Implementation and comparison

[main.rs](main.rs) instantiates Rust BTreeMap collection over the
[ordered validator action](../RE-001-node115-alt-vote-ordering/) and
the [128-byte layout](../RE-001-foundation-vote-value/). The allocation
model, L1Map and action definitions are repository MIT inputs.
The key interpretation is supported by the caller and iterator. The
tracker fields are layout stand-ins. Retaining split_off and field
drops influences inlining and does not establish additional node calls.

Two clean object builds agree. The complete post-ThinLTO bulk_push
symbol has 1976/2126 equal bytes raw and 1974/1974 outside the 38
four-byte PC32, PLT32 and GOTPCREL operands with addend -4.
One relocation-qualified root, zero raw-identical or unmatched roots.
CFI and 112 LSDA bytes agree. [census.json](census.json) records both
body hashes, FDE, operands, resolved GOT/import roles, assertion strings,
node.rs Locations and the full masked peer search. The other body
at 0x4caf6d0 has different destinations and earns no credit here.
No direct vtable operand was identified.

| Direct helper | Compiled / target bytes | Result outside fields |
|---|---:|---|
| 0x2672ee0 iterator next | 4214 / 841 | extent mismatch |
| 0x2823750 vector iterator drop | 242 / 242 | equal |
| 0x1c5f5f0 action drop | 1067 / 82 | extent mismatch |
| 0x1c5e710 value drop | 217 / 342 | extent mismatch |
| 0x1cbf350 bulk_steal_left | 1403 / 1403 | equal |
| 0x1c56860 pending pair drop | 83 / 83 | equal |
| 0x1c5ad50 dedup iterator drop | 118 / 118 | equal |

The checker independently re-compares the [older iterator
body](../RE-001-node115-alt-vote-maps/) and value drop against their
FDEs. They qualify with 795/841 and 295/342 raw bytes. These witnesses
do not resolve local symbol placement. No helper registration or gate
change. Deeper calls, allocator implementation, indirect callers, linked
unwind metadata and whole-ELF identity remain open. Next test whether
sharing the action variant drops across crates recovers the 82-byte body.

## Reproduce

Linux x86-64 CPUs 0–3, rustc 1.95.0, Python 3.12 with assertions,
Capstone 5 and pyelftools. Run from the repository root. [build.sh](build.sh)
uses only rustc, the sysroot and repository sources. Two codegen units,
opt-level 3, overflow checks, ThinLTO import limit 100. No target or
probe execution. [offline.log](offline.log) includes 17,008 bit flips,
38 redirects, both one-byte shifts, truncation and extension, all rejected.
Omitting split_off produces 6678 bytes. Import limit 120 produces 1934.

    p=research/work-items/RE-001-foundation-vote-loader
    d=$(mktemp -d work/vote-loader.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x1d2e500 --stop-address=0x1d2ed4e artifacts/node/115/hl-node
