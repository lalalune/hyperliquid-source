# RE-001 #3914 · Compiled ordered intersection at 0x36931e0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
FDE 0xe003d4 spans [0x36931e0,0x3693566). Source reference
8bf9867cbffe32a5f335b85e251438a00fc1a71a. MIT. Partial l1-shared
investigation. Ownership remains undecided in the binary inventory.

## Result

| join object | bytes | raw equal / overlap | outside fields / eligible | exact instructions / target |
|---|---:|---:|---:|---:|
| previous O2 |702|98/702|96/678|8/215|
| previous O3 |1396|58/902|57/854|6/215|
| integrated O2 |878|607/878|596/829|115/215|

All comparisons start at join+0 against the FDE start. No realignment,
branch mapping, nop removal or register substitution. Outside fields excludes
the union of object RELA operands (four bytes, types PC32, PLT32, GOTPCREL)
and target external rel32 calls and RIP displacements. The latter are
conservative exclusions, not proof of original relocations. Exact instructions
require identical bytes at the same decoded start, touching no excluded byte.
233 eligible bytes differ and 24 target bytes lack counterparts. Logs retain
body hashes, raw differing offsets in hex, extents and relocation records.

The earlier RE-001-i3914-115-36931e0 probe passed state through a visitor.
join.rs connects its iteration and lookup to RE-004-node115-bole-pair-values
and implements the signed per-row reduction from
RE-001-i3914-l1-shared-ownership-tag3-net. Replay changes the valuation
export attribute to inline(never) in a temporary module to preserve the
observed call boundary. Position occupies 32 bytes. The 128-byte Reserve
prefix leaves 48 opaque bytes in the 176-byte value. The 64-bit unsigned
key uses usize for Env. Argument order remains position, reserve, ledger,
key address, books. These are layout hypotheses.

At +0x228 and +0x2a9 both builds of the integrated source emit direct calls
with PLT32 operands for search and values. The node reaches 0x455b7b0
and 0x4215360 there. The earlier tree step at +0x165 uses GOT indirection
in the object versus a direct call to 0x37ccd60. No destinations were patched.
The object tests bit zero of Result tags where the node compares whole
bytes. Invalid tags are outside Rust Result semantics. The sign checks share
one unwrap site. At +0x2e4 both subtract RCX from RAX after loading
rsp+0x98 then rsp+0x88. The reversed control scores **597** eligible bytes
but swaps the loads and fails that order check. Shrinking the row by eight
bytes scores 592. Removing both iterator/search inline barriers in exploration
grew join to 1642 bytes. A separate opaque two-result extern with two unwrap
sites reached 902 bytes but used an indirect valuation call.

## Offline replay

From repository root with Python 3.12.14, Capstone 5.0.7, pyelftools 0.33
and installed rustup 1.95.0 toolchain (rustc 59807616e, Linux x86-64 std).
Tested on macOS arm64. Set TMPDIR to a writable scratch directory.

```sh
set -eo pipefail
p=research/work-items/RE-001-i3914-compiled-36931e0-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$p/replay.py" baseline | diff -u "$p/baseline.log" -
python3 -I "$p/replay.py" new | diff -u "$p/new.log" -
```

Replay pins all three imported sources and artifacts/node/115/hl-node.
It runs rustup run 1.95.0 rustc --crate-type=lib
--target=x86_64-unknown-linux-gnu --emit=obj -Copt-level=2 probe.rs,
also level 3 for the prior probe. Integrated builds add --edition=2021
-Ccodegen-units=1 and repeat the body and relocation comparison.
No linking or execution. Diagnostic report is a declaration only.
Helper identity, placement, diagnostic data, unwind and whole-ELF equality
remain open. Next isolate tree-step visibility and the duplicated miss
backedges. No registry or gate change. Identity remains false.
