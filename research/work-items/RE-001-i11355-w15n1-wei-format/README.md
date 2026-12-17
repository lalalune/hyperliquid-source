# RE-001 #11355 / #3929: Wei diagnostic function and a rejected-copy destination audit

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base snapshot: `1f0f5564caf627047973d7736eff1c40ec380767` (coordinator/w15).
Component allocation: assets; function ownership is inferred from the complete
`Wei` diagnostic literal, not inherited from an adjacent GOT entry.
All addresses below are ELF virtual addresses, without load bias.
New Rust and Python are independently authored MIT code. No target code is executed.

## Bounded result

The previously unregistered complete native function `0x434eaa0..0x434eb2e`
has a fresh Rust candidate. Its entire 142-byte body matches with only six
four-byte RIP relocation fields normalized. The separately compiled 19-byte
name-formatting adapter matches `0x46dd7f0..0x46dd803` with one RIP field
normalized. These are relocation-qualified comparisons, not raw executable
identity or a full dependency-closure claim. No bytes are transplanted or linked
into generated code; no registry, existing evidence or progress gate is changed.

The historical rejected pair `0x54c8980` versus `0x54c8710` remains inadmissible
as an exact copy. Replay checks every PC-relative site (including short local
branches) in both complete 618-byte bodies. All destinations are identical or
corresponding local offsets except the call at `+0x214`. That call reaches
`0x54c5f30` versus `0x54c64a0`. Their complete 1,383-byte bodies differ outside
relocations; for example the corresponding member-address instructions at
`+0x272` use offsets `0x3ad8` and `0x4648`. Same destination addresses require
no speculative read past an object's end. A concrete structural mismatch is
sufficient to reject; semantic equivalence of these two callees is not claimed.

## Observations and ownership limits

The new function constructs two formatting arguments: a three-byte `Wei`
name and the loaded u64 value. It invokes `core::fmt::write` with the complete
five-byte formatting template `c0 01 28 c0 00`, then conditionally writes `)`
through the writer vtable's +24 slot. An error from the first operation bypasses
the suffix. The source models that behavior with two `write!` calls and a name
adapter using `Formatter::pad`. This adapter is an independent implementation
choice, not recovery of the original Rust type name or declaration.

All six outer destination operands are checked against fresh object relocations:

| Field offset | Target referent | Check |
| --- | --- | --- |
| +0x0a | 0x7cab5e | Entire source object equals three-byte `Wei` |
| +0x30 | 0x46dd7f0 | Complete compiled adapter body |
| +0x44 | GOT 0x64e0a98 -> 0x1689420 | Source u64 Display symbol; frozen target registry identity |
| +0x57 | 0x433a2e | Entire five-byte compiled template |
| +0x68 | GOT 0x64df6f0 -> 0x1680500 | Source core::fmt::write symbol; frozen target registry identity |
| +0x77 | 0x7cab61 | Entire one-byte suffix |

The adapter's GOT operand is `0x64df720 -> 0x167fa70`, identified in the focused
registry record as `Formatter::pad`. These registry records are frozen in
`records.json`; replay verifies their target body hashes against the authenticated
ELF when present. Their source files are neither imported nor required by replay.
Existing labels support destination identification, not fresh recursive equivalence.
The arbitrary caller-supplied writer vtable and standard-library helper closures
are not reconstructed in this packet.

A deliberate extent correction is preserved: exploratory scanning of several words
starting at GOT slot `0x64e78d0` encountered `0x64e78e8 -> 0x434eaa0`. The actual
instruction at `0x54c61a9` reads only slot `0x64e78d0 -> 0x3bf61d0`. It does NOT
call the new formatter. Replay asserts the real operand and absence of a reference
to the adjacent slot in that complete callee. The formatter was an incidental
unregistered discovery, not a proved child of the rejected copy. The existing
begin-block packet records its pointer but contains no body reconstruction.
This distinction prevents precisely the out-of-object inference under review.

## Replay and validation

From the repository root, with Python 3.12.3, capstone, pyelftools and installed
rustc 1.95.0 (`59807616e`, 2026-04-14):

```sh
python3 research/work-items/RE-001-i11355-w15n1-wei-format/replay.py
python3 research/work-items/RE-001-i11355-w15n1-wei-format/check_paths.py
(cd research/work-items/RE-001-i11355-w15n1-wei-format && sha256sum -c MANIFEST.sha256)
```

No required arguments, network, Cargo dependencies, historical Git objects,
services or captured-code execution. Compilation uses `--crate-type=lib --emit=obj
-C opt-level=3 -C panic=unwind`; tests use `--test` with the same optimization and
panic flags. Temporary outputs are created inside the packet and removed.
`collect.py` documents the initial focused extraction; replay does not import it
or repository analysis tools. The full target digest, precise byte slices, six
actual FDE range prefixes and selected RELATIVE relocations are independently
verified during repository replay. The FDE encoding check is specific to these
records (pcrel sdata4 start, udata4 range); it is not a general unwind parser.

`replay.log` retains the complete parent operand audit and fresh comparison output.
`target-disassembly.txt` is GNU objdump 2.42 output with trailing whitespace removed. The whole target is never
executed. Compiler output is compared before running only the newly built tests.

Controls include every one-byte XOR-1 mutation across the 142-byte target body,
including its normalized relocation fields: each fails either complete decoding,
normalized code comparison or destination comparison. Every data-object byte is
mutated independently, and truncated/extended objects fail exact extent equality.
Positive controls are the actual fresh full-body and whole-object matches.
Rust tests cover 62 u64 decimal boundary inputs, external formatting-option
independence, and rejection at each of four writer calls for four input values.
They verify error propagation, successful output and absence of later writes.
They do not execute or emulate the target.

`path-check.log` records two fresh builds in isolated absolute packet locations,
including a nested path with a space. Only candidate.rs, records.json and replay.py
were copied. Python independently compared normalized function identities, without
crate hashes or machine-specific Cargo paths. Such isolated runs explicitly report
frozen-slice mode if the target is absent; they do not claim fresh authentication.

Earlier local candidates were rejected: direct literal formatting folded the name
into the template; one combined formatting call lacked the target's separate
suffix/error branch; direct `Formatter::write_str` kept an out-of-line call. A
non-inline name adapter emitted a GOT load instead of the target's LEA. These
were source-shape/ABI mismatches, not accepted masked matches. The final inline
adapter removes that opcode mismatch without expanding the allowed mask.

## Repository checks and remaining gaps

`make doctor`: static analysis ready; exact rebuild not ready; Ghidra unavailable.
`make reproduce`: passes (retained in reproduce.log).
`make verify`: target authentication and imported-source checks pass, then the
pre-existing packet digest mismatch for `../../../src/node115-base/src/l1_map.rs`
fails verify_packets. See verify.log. No shared file was changed to repair it.
`make catalogue-check`: fails on existing evidence digest drift in
`research/work-items/RE-004-i3908-a-perp-amounts/records.json`; see catalogue-check.log.
Full unsharded make test was intentionally not run; the coordinator owns it.
The focused replay and Rust tests are the relevant new-code checks.

This packet neither revises all historical rejections nor closes #11355/#3929.
Original concrete type/caller attribution, standard-library transitive closure,
caller-supplied writer ABI, full data integration, EH integration and whole-ELF
identity remain open. No numerical reconstruction credit is requested. Next:
validate the formatter's actual caller and full library helper closure before any
registration; retain the rejected parent until its distinct callees are rebuilt.
