# RE-002 #3929 · Socket option diagnostics in #115 Hyper connect

Tested base 9db3ecb8aeb997a60d0e196669550811521923cf. Linux x86-64 node
#115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
This packet adds a static verifier, its stdout, this report and a relative
manifest. Coordinator candidate for partial placement within the existing
node115-hyper-read-2e7db50 row only. No new extent, gate or registry edit.

## Question and result

Can the fork's option failures be distinguished and their diagnostic
references predicted without reading the target displacements as bindings?
The [registered comparison](../RE-002-i3929-elf-http-read/) followed the
references and checked metadata. Here the reverse lookup starts with
patched source coordinates and independent RELATIVE data. All **27 PC32
expressions** predict the target bytes. This explains 108 of 482 raw
differences in the 3,229-byte caller, leaving 374 in 95 open fields.
The [earlier socket2 proof](../RE-002-node115-dep-vendored-crates-socket2-0-4-10-proof/)
covers 23 other fields with 92 differences. Combining the two lists
leaves 282 differences in 72 fields, conditional on that earlier proof.

| setsockopt call | SOL_SOCKET option | Failure edge to | Patched warning line | Inferred operation |
| --- | ---: | --- | ---: | --- |
| 0x2e7dc57 | 9 | 0x2e7dd72 | 648 | enable keepalive |
| 0x2e7e0b9 | 2 | 0x2e7e0c8 | 681 | reuse address |
| 0x2e7e23d | 7 | 0x2e7e24c | 687 | send buffer |
| 0x2e7e3d1 | 8 | 0x2e7e3e0 | 693 | receive buffer |

The actual FDE at 0x11b6988 covers [0x2e7db50,0x2e7e7ed) and points
to LSDA 0x28c4ec. All 628 decoded instructions fit and local jumps land
on boundaries. Each table entry calls through the unique setsockopt
GLOB_DAT slot, with level 1 and size 4. A -1 result reaches a conditional
diagnostic. Both buffer paths use unsigned cmp/cmovb with 0xffffffff,
consistent with saturating the requested size to u32. The keepalive
entry is the enable step before the previously placed 0x5c68610 helper.
The two registered socket2 bodies already account for 454/454 bytes.

For each failure the fall-through of the level guard selects an interest
load in the probe's relocation list. The unique event name selects
metadata by its incoming string reference. The module, file, line,
single message field and reciprocal callsite pointer check that choice.
Metadata order differs from option order. Each site predicts four
references including the interest byte at +16 and a cold registration
path back to the main load. The zero-field branch selects the cold
Location reference. Full file bytes, length and line with column 13
uniquely select its record. A unique length-prefixed format string gives
the sixth field per warning. Three other references use unique bind and
nonblocking literals, including an interior reference with addend 5.
The FieldSet panic text occurs 62 times in .rodata and is left open.

The verifier computes S+A-P directly and compares bytes without rewriting
code. Only source offsets, symbols, kinds, widths and addends select the
fields. Recorded target operands and destinations are unused. The log
retains predicted and actual bytes. One control flips a displacement bit
in memory. Another substitutes the valid send site for the receive
interest load. Both must fail at +2236 independently of the ELF digest.

## Provenance and limits

[Build provenance](../RE-002-build-provenance/provenance-115.json)
records hyper-fork and both socket2 directories. The [inventory](../RE-002-node115-vendor-inventory/)
accepts the other release at both single-coordinate line-bound checks.
The [client harness](../RE-002-i3929-p01-hyper-fork-client/harness/)
uses a reconstructed local patch on Hyper 0.14.16, socket2 0.4.10
(9f7916fc008ca5542385b89a3d3ce689953c143e9304a9bf8beec1de48994c0d)
and libc 0.2.191. Matching warning sites support that client hypothesis.
They cannot identify a unique socket2 revision, exclude local edits,
or recover the private build graph. This replays the saved Rust 1.95.0
ThinLTO object excerpt and relocation records. No new compilation,
helper identity, runtime tracing, LSDA equivalence or full link claimed.

## Offline replay from the root

Python 3 with Capstone 5.0.7 and pyelftools 0.32. The default run uses
the four tabulated coordinates. The additional source check used the
public archive from https://static.crates.io/crates/hyper/hyper-0.14.16.crate
saved in ignored work/socketparams/h.crate, pinned by the census lock
SHA-256 b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55.
It applies only the http.rs patch in temporary storage with zero fuzz
and checks the file digest, method and exact warning lines.

~~~sh
p=research/work-items/RE-002-node115-dep-socket2-socket-parameters-proof
python3 "$p/verify.py" | diff - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" work/socketparams/h.crate
~~~

Both replays passed. make doctor passed. make verify failed before
integration on an unrelated packet digest for src/exchange/src/perp_trade_limits.rs
on both 7d2f6c337a and the tested base. No shared files changed.
