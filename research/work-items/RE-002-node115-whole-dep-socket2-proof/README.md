# RE-002 #3929 · socket2 caller attribution on Linux x86-64 #115

Base `1ea8993f74015a72e62f4db038bac89fd5754044`. Sole ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

The same optimized internal keepalive body can come from **all three**
tested socket2 releases. The distinguishing evidence is in the callers.
I compared both borrowed and raw descriptor conversion sites for each build,
discarding the entire source directory prefix before scoring. Each of
three target signatures (message bytes, basename, line, column) selects
one of six compiled sites.

| Caller FDE start | Negative branch destination | Normal path direct target | Matching compiled site |
| --- | --- | --- | --- |
| server 0x2e6ba40 | 0x2e6c4a2 | 0x5c68520 | 0.5.7 borrowed sockref.rs 89:9 |
| client 0x2e7db50 | 0x2e7e571 | 0x5c68610 | 0.4.10 raw socket.rs 105:17 |
| Tokio listener 0x5ce0090 | 0x5ce0111 | 0x5cf2580 | 0.6.5 borrowed sockref.rs 88:9 |

The [inventory](../RE-002-node115-vendor-inventory/source-coordinate-results.json)
accepted both older releases at both versioned coordinates by line bounds.
The [provenance](../RE-002-build-provenance/provenance-115.json) leaves
the third directory unversioned. Actual compilation separates the older
raw checks by one line (105 vs 106) and the borrowed checks by 24 lines
(113 vs 89). The newer raw conversion instead compares against -1 and
uses an eight-byte expect message. The borrowed checks branch on sign.
The two older target callers separately exclude -1 before their sign tests.
Those facts concern emitted instructions only. No invalid descriptor was used.

The [server/client analysis](../RE-012-keepalive-source-115/CONTRACT.md)
and [Tokio build](../RE-002-node115-tokio-driver-link/README.md) supply
role names. The verifier decodes complete caller FDEs from the actual ELF,
checks local branch boundaries and a fall-through route to each direct
call assuming normal returns and conditional branches untaken. The third
edge goes to registration code, outside the keepalive comparison.
The two borrowed sites share panic slot 0x64df730. The raw site uses
0x64e0d10. Their RELATIVE destinations and the Location path pointers
are read from .rela.dyn. Source PC32 references lead to the message
and Location, whose absolute relocation leads to the file bytes.
The source GOTPCREL symbols are logged. Target panic callee implementations
and full caller equivalence are outside this comparison.

## Build and scope

The verifier reuses [the previous builder and placement checks](../RE-002-node115-public-rust-dependency-recovery/verify.py)
for the licensed 0.4.10/libc 0.2.149 and 0.5.7/libc 0.2.150 archives.
It additionally builds an rlib with the same flags for each borrowed probe.
The third pair uses the [verified local trees](../RE-012-node115-net-utils-offline-lock/packages.tsv)
for 0.6.5/libc 0.2.191, including the repository's trimmed socket2
manifest. An initial standalone offline Cargo attempt requested unavailable
libc 0.2.172 from the crate lock. The verifier omits that lock only in a
temporary copy and patches libc to the pinned local tree. All three use
Rust 1.95.0, optimized socket2 with feature all, one codegen unit and
link-dead-code. The MIT probe instantiates SockRef for a TcpListener.
No target or probe execution, downloads or source edits are involved.

All three complete source FUNCs have a 227-byte FDE. Before placement
215 bytes agree at either VA. Three setsockopt fields and one
__errno_location field use the unique named GLOB_DAT slots. After
GOTPCREL placement all 227 bytes agree at each address without masks.
The 69 bytes before the first relocation are necessary for any exact
copy. Searching every offset of the 83,719,936-byte .text finds two
candidates, both exact complete FDEs. This excludes a third identical
placement under these relocations. Other code generation and inlining
remain possible. The earlier unoptimized 418-byte mismatches stand.

For coordination, add 0.6.5 as an alternative witness to the two existing
socket2 rows only. **Zero new coverage bytes.** Caller evidence favors the
table within this candidate set. It cannot prove the linked helper came
from the same crate instance, an original Cargo lock, compiler flags,
a unique upstream version or absence of local changes. Private Hyper fork
behavior and runtime imports remain open. No gate change.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64. Base `make doctor` and `make verify` passed.
Replay from repository root with Python, Capstone and Rust 1.95.0.

```sh
p=research/work-items/RE-002-node115-whole-dep-socket2-proof
python3 -B "$p/verify.py" >work/socket2-replay.log
cmp "$p/offline.log" work/socket2-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [Raw offline results](offline.log) contain all six
compiled signatures, three caller paths and six whole-body comparisons.
After authenticating the original, the control changes the client Location
line in an in-memory ELF copy from 105 to 106. Re-parsing rejects 0.4.10
and selects 0.5.7 despite the unchanged versioned path. The last FDE
line in the log belongs to that control.
