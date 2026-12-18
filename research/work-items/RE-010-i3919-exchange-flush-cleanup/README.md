# RE-010 #3919 | What gets dropped if the second side fails to clone?

Exchange orchestration, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 246f501b602216bdff1eba0a04e6338cbf12e80a. Three selected Rust
core drop functions, no first-party byte credit or gate change. ELF VAs
below have exclusive ends. Static analysis only.

## Evidence

The two paths through the [TWAP flushers](../RE-010-node115-twap-tag4-cleanup/README.md)
both clone an array one element at a time. The call-site tables give the
same cleanup landing pad to the two calls within each flusher. R14D starts
at zero and becomes one between the calls. On unwind RSI takes R14.
Consequently the first failure skips all elements and the second drops
just the first completed element. This is the initialized prefix of the
destination. Each route separately cleans up the source pair afterwards.

| Route and caller | Clone calls | Landing pad and slice call | Slice FDE | Source pair drop |
| --- | --- | --- | --- | --- |
| Spot 0x241a3c0 | 0x241aa4a, 0x241aaba to 0x296cfa0 | 0x241af61, 0x241af77 | 0x2301ab0..0x2301b1e | 0x241af91 to 0x2429a70 |
| Perpetual 0x2419810 | 0x2419d32, 0x2419db2 to 0x296d3c0 | 0x241a1df, 0x241a1f2 | 0x22ff600..0x22ff66e | 0x241a209 to 0x2428f90 |

Both slice functions accept pointer and count in RDI and RSI. Each returns
immediately on zero. They differ only at +19 and +35, the initial pointer
bias (200 or 192) and stride (296 or 288). Relative to that biased pointer,
capacity -8 skips the free for zero or the sign-bit-only sentinel. Otherwise
the pointer at +0 is freed with capacity times 32. A dword of 2 at -144
skips the second field. For the other tags, positive capacity at -104
frees the pointer at -96 with the same scale. These are the two ownership
regions of the [entry model](../RE-010-i3919-exchange-record-pair/README.md)
viewed from a different base. Here each stride includes its own prefix.

Two other unwind sites, 0x241a383 and 0x241b061, call the same payload
destructor 0x2438460..0x2438510. A first word of 0x8000000000000000
selects a node shifted by eight bytes and the trailing descriptor at
+176. Nonnegative selects the unshifted node and +168. Other negative
values skip both. Both node calls reach 0x2437740. If either unwinds,
the LSDA directs cleanup of that same trailing descriptor via 0x243a3f0
before _Unwind_Resume at 0x63f0a50. The node contains a vector whose
normal and cleanup loops both call 0x230af10 on 168-byte elements.

## Implementation and comparison

The MIT probe adapts the preceding record model. Side uses a tagged
descriptor with a signed capacity and a separate optional vector. The
payload uses a recursive owned node and Option<Vec<[u64; 4]>>. The array,
String and opaque prefix types model layout and destructor obligations.
They do not establish nominal types, field meanings or valid constructors.

| Function | Raw | Outside four-byte operands | Placed | CIE / FDE / LSDA bytes |
| --- | --- | --- | --- | --- |
| 0x2301ab0 | 106/110 | 106/106 | 110/110 | 24 / 48 / 0 |
| 0x22ff600 | 106/110 | 106/106 | 110/110 | 24 / 48 / 0 |
| 0x2438460 | 158/176 | 156/156 | 176/176 | 32 / 60 / 20 |

Two clean object builds agree. census.json stores each source offset in
bodies.bin, target bytes, masks, symbols, call sites and exception records.
Only PLT32 and GOTPCREL fields are placed with S-P-4. Destinations are
observed bindings. Each new body is unique outside these fields among
equal-length FDEs. The 12 optional-vector copies are never counted. The
two linked 297-byte node bodies are checked only at their actual destinations
as controls. The local node's object FDE has four extra trailing CFI no-ops
(108 vs 104 bytes). The child FDE places exactly. The recursive call symbol
resolves to the nonlocal child. Both 28-byte exception tables agree.

The checks reject changed extents, every single-byte low-bit mutation,
substituted symbols and changed addends. A 16-byte row build changes both
shift counts in each slice and the direct shift in the payload from 5 to 4.
The route swap disagrees at both offsets even with the allocator masked.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e) and LLVM 22.1.2. The script uses the event-append
builder with cargo +1.95.0 rustc -j 4 --quiet --release --offline --locked,
-p exch --lib, -Csave-temps, two CGUs, opt-level 3, ThinLTO, overflow checks
and RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
No captured or rebuilt code is executed.

    p=research/work-items/RE-010-i3919-exchange-flush-cleanup
    python3 "$p/census.py" >work/flush-cleanup.log
    cmp "$p/offline.log" work/flush-cleanup.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x2419810 --stop-address=0x241b097 artifacts/node/115/hl-node

The caller checks cover the named paths. Remaining work includes the
complete clone and flusher bodies, allocator and unwind runtime, global
symbol placement, other record users and whole-component equivalence.
Next compare the larger inlined dispatcher at 0x2429210.
