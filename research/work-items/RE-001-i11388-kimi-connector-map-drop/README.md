# RE-001 / #11388: Hyper connector override-map payload destructor

- Component ID: `transport` / private `z_forks/hyper-fork` connector.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `870e434b4dc35e5f6e7310b1b19d5dd9a6a3ac48`;
  prior connector caller evidence is
  `research/work-items/RE-001-i11388-w11n47-connector-arc`, and the selector model is
  `research/work-items/RE-001-i11388-r6w19-hyper-override-uri`.
- Claim status: binary observation plus independently compiled Rust comparison;
  the original source identifier spelling remains an inference.
- Scope included: the complete payload destructor reached by the established
  connector `Arc` cleanup. Excluded: the full connector, selector, allocator,
  panic/unwind implementations, other fork functions, and acceptance gates.

## Bounded question and result

What concrete container is dropped at **ELF VA `0x2e8ac00..0x2e8afb9`**, the
953-byte callee left open by the connector `Arc` packet, and can independently
authored Rust reproduce it?

The complete FDE is the drop glue for a **`BTreeMap<String, SocketAddr>` Some
payload** in the connector override field. The prior caller evidence places the
Option discriminant at allocation `+0x30` and passes allocation `+0x38` to this
callee. Thus the outer field remains 32-byte `Option<BTreeMap<...>>`; this callee
receives only its bare 24-byte map payload. This resolves the prior opaque
payload without changing the earlier `Arc` cleanup result.

Two fresh linked Rust builds have the exact target extent and reproduce **917 /
921 non-relocation bytes**. Only four bytes differ outside actual relocation
fields, caused by swapping two independent register-zeroing instructions. Raw
identity is **917 / 953 bytes** because all 32 relocation-field bytes also
differ. Masking only the eight actual four-byte relocation fields gives
**949 / 953 equal bytes**, not a complete match. No byte-window registration,
catalogue credit, or progress gate is requested.

## Binary evidence

All addresses are original ELF virtual addresses, not Ghidra-rebased addresses.
The selected FDE starts at file offset `0x2e89c00`; its body SHA-256 is
`1a4930f8070b161b735c97bb30ab3ddb8e11b7d8d9f926ff3b2c9f8066eb85ff`.
`observations.json` retains the complete target/source bytes, full disassembly,
all differences, source relocations, resolved target referents, and tool
versions. Analysis was complete for this FDE, not for the whole connector.

The map layout and allocation behavior are visible directly in the body:

- root pointer, height, and length are read at map offsets `+0`, `+8`, and
  `+0x10`;
- leaf and internal allocations use sizes `0x278` (632) and `0x2d8` (728);
- each occupied entry releases its `String` key through the allocation at key
  triple `+8`, with the length loaded from the triple at node offset `0x168`
  plus 24 times the entry index;
- `SocketAddr` has no separate drop call. The source model's compile-time
  assertions establish `String` 24 bytes, `SocketAddr` 32 bytes, bare map 24
  bytes, and Option of that map 32 bytes on the comparison toolchain.

The two impossible-state panics resolve to the Rust 1.95.0 standard library:

| Body relocation offset | Target slot / resolved referent | Meaning |
| --- | --- | --- |
| `0x37`, `0x315`, `0x36f`, `0x397` | GOT `0x64df4a0` -> `0x635de30` | sized release, flags zero |
| `0x39e` | Location `0x645ba48` | `library/alloc/src/collections/btree/navigate.rs:600:48` |
| `0x3ad` | Location `0x645ba78` | `library/alloc/src/collections/btree/navigate.rs:198:39` |
| `0x3a4`, `0x3b3` | GOT `0x64df830` -> `0x1680c10` | `core::option::unwrap_failed` |

The only non-relocation difference is body range `0x15e..0x163`:

```text
target: 31 c0 45 31 e4    xor eax,eax;    xor r12d,r12d
source: 45 31 e4 31 c0    xor r12d,r12d;  xor eax,eax
```

Both instructions are independent and all following bytes align without
normalization. This is a code-generation scheduling mismatch, not evidence for
a semantic difference. It is nevertheless retained as an unmatched difference.

## Independent Rust and comparison

`model.rs` uses only `std`, calls `drop_in_place` on a mutable bare
`BTreeMap<String, SocketAddr>`, and declares a minimal global allocator to
preserve the observed sized-release ABI. `stub.c` supplies link-only allocator
symbols. Neither stub nor generated probe is executed, and neither is presented
as a recovered node allocator. No captured code or bytes enter the source build.

The exact comparison configuration is Rust 1.95.0 (`59807616e`, 2026-04-14),
edition 2021, `opt-level=3`, overflow checks, ThinLTO, one codegen unit, and GNU
ld `--emit-relocs`. ThinLTO at the final link is necessary to inline the B-tree
`dying_next` traversal into the selected drop glue. The eight retained
`.rela.text` records are four-byte `GOTPCREL` or `PC32` fields at the offsets in
the table above; no other bytes are masked. GCC 13.3.0 compiles only the
link-only C stub. There are no Cargo dependencies or downloads.

The two entire linked probe files are identical, SHA-256
`eda18844de8d137741cd5ccda5ed9bc4052cf53d2803a2bcf6a2e69056672973`.
The selected source body SHA-256 is
`ff15ba9febbe90353cb70e90b830221e8e2a469028664adac4b6145e18f93c83`.

Controls compiled or checked by the replay:

- an outer `Option<BTreeMap<String, SocketAddr>>` drop wrapper also happens to
  be 953 bytes but has 133 differing bytes (820/953 raw equal), rejecting it as
  the selected callee;
- `BTreeMap<String, u64>` produces a different 949-byte body;
- copying only the five scheduling bytes **in memory** yields equality after
  the 32 actual relocation bytes are masked, localizing the complete residual;
  no patched artifact is emitted;
- a one-byte unmasked opcode mutation, a changed allocator RIP referent, and a
  truncated body are all rejected;
- the current byte-window registry has zero overlaps with this FDE.

These are static compiler and parser controls, not runtime behavior tests.
Malformed map invariants are outside the valid Rust input domain; no target
execution or emulation was performed.

## Reproduce

From the repository root on Linux x86-64:

```sh
python3 -B research/work-items/RE-001-i11388-kimi-connector-map-drop/replay.py
(cd research/work-items/RE-001-i11388-kimi-connector-map-drop && sha256sum -c MANIFEST.sha256)
git diff --check
```

The replay authenticates the full target, validates the exact FDE, compiles two
fresh probes and both negative source models into a temporary packet-local
directory, removes that directory, and compares every fresh observation with
`observations.json`. `--record` regenerates that file and must be used only
after reviewing every difference. Python 3.12.3, Capstone 5.0.7, pyelftools
0.33, the shared static `tools/x86_115.py` ELF parser, Rust 1.95.0, and GCC
13.3.0 are recorded in the observations. No network or captured execution is
used.

## Repository validation

- `make doctor`: passed; analysis ready, exact whole-node rebuild not ready.
- `make verify`: target signatures, imports, and pins passed before the packet
  verifier failed on `src/node115-base/src/l1_map.rs`.
- `make catalogue-check`: failed on
  `research/work-items/RE-004-i3908-a-perp-amounts/records.json`.
- Both failing files are byte-identical to `HEAD`; their actual hashes and last
  path commits are retained in `baseline-failure.json`. Neither was modified.
- `make reproduce`: passed.
- The prior selector replay, prior connector `Arc` replay, and this packet's
  replay: all passed.
- The full `make test` expands to 3,366 test files. It was stopped during file
  122 after approximately nine minutes; the retained partial output contains no
  failures. The full suite was **not completed** and is not claimed to pass.

Exact output is retained in `verification.log`, `reproduce.log`, and
`offline.log`. The packet manifest is checked separately after finalizing these
logs.

## Results, limitations, and next question

This packet establishes the concrete override-map payload type/layout and
recovers its drop semantics in independently authored Rust. It does **not**
establish complete byte identity, caller/selector equivalence, production build
flags, helper closure, or whole-fork reconstruction. The allocator, Option
unwrap panic, unwinding, caller-owned Option discriminant handling, and full
connector future remain separate obligations. Issue #11388 remains open.

The next bounded question is whether the complete private selector
`0x2e7c100..0x2e7d609` can be rebuilt using the now-established
`Option<BTreeMap<String, SocketAddr>>` field layout and its displayed-URI input,
without masking the constructor's remaining traversal and cleanup differences.
