# RE-001 / #11362 / #3929: table-owned SHL and SHR handlers

Component: EVM dependency dispatch. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2` (coordinator w13).
Only this new packet is changed. No registry or milestone credit is requested.
All newly authored source and documentation here are MIT licensed.

The bounded result closes two concrete table-to-complete-FDE bindings and
reconstructs both complete handlers in independent Rust. Neither selected
address had a window in the supplied snapshot's registry or an address mention
in work-item Markdown. `selection.json` preserves the focused neighboring
records used for table corroboration; this is a snapshot check, not a claim
about work queued elsewhere. No previous SLT/SGT result is repeated.

## Observations

Addresses are ELF virtual addresses, not rebased Ghidra addresses. `records.json`
pins file offsets, raw bytes, relocation records, FDE offsets and extents.
`disassembly.txt` contains every instruction of both handler FDEs.

| Owner table | Slot | RELATIVE relocation site | Target FDE (exclusive end) |
| --- | --- | --- | --- |
| `0x649eea0` | `0x1b` | `0x649ef78` | `0x546b7e0..0x546b915` |
| `0x649eea0` | `0x1c` | `0x649ef80` | `0x546b920..0x546ba4e` |

Both relocations are x86-64 type 8, with the target FDE start as addend.
The two neighboring DUP1/DUP2 bindings at slots `0x80/0x81` point to
`0x50b4810/0x50b49d0`. Those existing named dependency records corroborate
that this is the interpreter opcode table; their code receives no new credit.
The target symbol display from objdump is an unrelated nearest dynamic symbol,
not a label for either handler.

The enclosing owner FDE is `0x4f00f10..0x4f012ef` (991 bytes). At `0x4f00fe2`,
`lea rsi,[rip+0x159deb7]` resolves to the same table. The subsequent instructions
set destination to `rsp+0x38`, set `edx=0x800`, and call through GOT `0x64df508`.
This closes the concrete table reference from that owner. The copy-like call's
implementation and the later indirect dispatch consumer are not reconstructed
here. Only the 23-byte reference/call setup is measured, not that whole owner.

For both handler bodies:

- The byte at interpreter `+0x1a9` is compared with 5 before reading stack length.
  Below 5, the return byte is `0x2b`, with state unchanged.
- Stack length is the qword at `+0x30`; length 0 or 1 returns `0x2c` unchanged.
  Otherwise length is decremented before reading the operand words.
- The stack pointer is at `+0x28`. Words are 32 bytes, four little-endian u64
  limbs. The top word is the shift count; the next word is the value and output.
- A nonzero upper limb of the count, or low limb at least 256, produces zero.
  Otherwise the first body shifts left modulo 2^256, and the second shifts
  right without sign extension. The popped count's storage is left unchanged.
- Success returns zero. Both bodies are leaves, with no calls, data references
  or relocations requiring helper substitution. The saved registers are restored.

The arithmetic implementation uses 128-bit halves in the independent candidate.
The static evaluator instead decodes and interprets the target's actual integer
instructions, including partial-register writes, carry/zero flags, conditional
moves, SHLD/SHRD, and callee-saved register traffic. Unsupported instructions,
unmapped accesses and excessive instruction counts fail closed. A third oracle
uses Python 256-bit integer arithmetic and independently predicts all state bytes.
The target is never mapped executable or called.

## Inferences and unknowns

SHL/SHR and EVM/revm ownership are semantic names inferred from table indices,
the neighboring named bindings, and the observed operations. The exact original
crate revision, source location, Rust type identity and hardfork name of spec 5
are not proved. The physical owner edge and handler semantics above are direct
observations. The interpreter's allocation invariant and external ABI are not
fully recovered. The candidate exports a C ABI for testing; the captured bodies'
original compiler ABI remains unknown beyond the observed pointer and return byte.

## Replay

From repository root, without arguments or networking:

```sh
p=research/work-items/RE-001-i11362-w13n17-shift-handlers
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`tools.json` records exact tools. Requirements are Linux x86-64, Python,
Capstone, pyelftools and rustc 1.95.0. No Cargo project or external crate source
is needed: `candidate.rs` uses only the Rust sysroot. The replay invokes rustc
with edition 2021, optimization level 3, panic abort and overflow checks off,
once for a cdylib and once for an object; flags are explicit in the script.
It executes only the independently authored candidate. All temporary compiler
outputs are private directories under this packet and are automatically removed.

At repository root, the replay hashes the complete artifact, obtains actual
`.eh_frame` FDE lengths, and checks every pinned target byte and relocation.
It compiles the Rust candidate, rejects object relocations in its two complete
STT_FUNC sections, and retains their raw hex, hashes and lengths in its output.
There are no normalization masks, byte transplants, external helper addresses
or mutable registry inputs. Every byte of both complete function extents is used
for the comparison; unequal extents are reported without aligned-byte credit.

A copy containing only `candidate.rs`, `records.json` and `replay.py` can also run
in an isolated directory. Such a run explicitly reports `target_authenticated:
false`; it verifies the pinned excerpt and Rust behavior, and does not claim to
reauthenticate the full target. `isolated-a.log` and `isolated-b.log` came from
two different absolute directory roots containing only these files. Both match
the root result apart from that explicit artifact-availability field. No
historical git objects or machine-specific Cargo paths are required.

## Results and controls

`replay.log` preserves the full root result and raw compiler comparison.

- 8,632 state cases pass. All 89 left-shift and 86 right-shift instructions are
  reached. Checks compare the return byte, every interpreter byte, the entire
  stack allocation including popped operands and sentinels, and preserved
  registers in the static evaluator.
- Every count 0 through 257, high-limb counts, zero/all-one/single-bit values,
  limb boundaries and deterministic random words are included. Spec bytes 4,
  5 and 255, lengths 0, 1, 2, 3, 1024 and 1025, and eight null-stack early-return
  cases exercise gate ordering and stack effects. Length 1025 is a defensive
  comparison control, not claimed reachable interpreter state.
- Four semantic code mutations (spec gate 5 to 6 and count cutoff 256 to 255,
  separately in each body) are rejected by changed observable behavior.
- Four binding controls reject a shifted table, an interior destination,
  swapped handlers and a shifted relocation slot.
- Every pinned body/relocation/owner byte is independently flipped and rejected
  by the integrity checker. These integrity checks are distinct from semantic
  mutation detection; no claim is made that every possible instruction mutation
  is distinguished by the behavior cases.

The candidate bodies are **256 and 283 bytes**, while the targets are **309 and
302 bytes**. Both raw comparisons fail. This is a tested complete semantic
reconstruction for the selected states, not byte equivalence, a formal proof,
or target runtime validation. Both candidate functions have no relocations;
there is no helper-normalization gap hidden by a mask. Wrapper, original ABI,
whole-table, whole-crate and whole-node identity remain open.

Baseline `make -j2 doctor verify` passed (`baseline.log`). Doctor reports Ghidra
unavailable and exact rebuild readiness false. `make -j2 reproduce` passed
(`reproduce.log`); its existing workflow also verifies retained visor inventory,
but this packet makes no visor implementation claim. The full unsharded test
suite was intentionally not run; the scoped replay supplies the new tests.
Repository-wide packet verification passed: 10,801 manifests and 79,035 entries,
with one pre-existing grandfathered missing-file row. An initial staged diff
check found trailing spaces in six disassembly lines; these were removed, and
the packet manifest was regenerated before the final checks.

Next question: recover the later consumer of the copied table and compare a
Rust calling convention/build configuration that explains these remaining
complete-body compiler differences. No full-scope acceptance gate is closed.
