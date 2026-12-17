# RE-012 #3911: connector diagnostic destructor and unwind ingress

- Component: transport; shared diagnostic helper reached by the connector.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (coordinator/w10).
- Status: independently authored Rust helper recovery with complete-body static
  comparison, conditional producer linkage and unwind evidence. No identity credit.
- Changes: only this new packet. No production crate, registry or gate changes.

## New result

The earlier connect-dispatch-abi packet left the error object's concrete table
and cleanup ingress unresolved. For **one connector error arm**, this packet
binds both and reconstructs the complete table-slot destructor. It does not
claim that every connector error has this table.

At `0x5ab4153`, the connector supplies an address and length 9 to `0x4ece1f0`.
The returned object is saved in R14 at `0x5ab4164`; after socket cleanup the arm
sets R12D to 2. Its common return at `0x5ab41f5` writes tag 2 and this pointer
into the caller's output. Wrapper `0x4ece1f0` calls constructor `0x4ece530`.
The constructor places table address `0x649e448` at the allocation's first
word. The actual R_X86_64_RELATIVE relocation at that table points to
`0x4ecde40`, the recovered destructor. This is a custom dispatch table;
its initial words must not be interpreted as a standard Rust trait size/align
header. No message contents or literal inventory are used.

The caller loads the pointer into R13 at `0x5ab2ad7`. Its actual LSDA has a
cleanup-only entry covering `0x5ab2b96..0x5ab2bc9`, containing calls to
`0x5c842e0` and `0x5c84210`, with landing pad `0x5ab2d6d`. That pad preserves
the exception, checks R14D against 2, then dispatches through the object's
first table slot at `0x5ab2d7d`. Thus the prior unresolved exception ingress
has an explicit call-site-table binding. This is conditional on either helper
unwinding; no captured exception was generated.

## Independent Rust and complete-body comparison

`recovery.rs` recovers the destructor at FDE `[0x4ecde40,0x4ecde88)`:
read the **low 32 bits** at object +8; only value 2 calls the nested cleanup
on object +16; release the 72-byte allocation with third argument zero.
Release also occurs if nested cleanup unwinds, followed by resuming the
original exception. The final 16-byte message pair is not separately freed.
The target LSDA binds the nested call to this exceptional release path.
“Diagnostic”, “backtrace”, and “release” are inferred role names; numeric
layout, arguments, branches and destination addresses are observations.

Two fresh Rust 1.95.0 offline compilations produce identical object hashes.
The complete source FUNC section is 73 bytes; the target FDE is 72 bytes.
There are **zero raw-equal complete functions out of one compared**. All 22
instructions agree under explicitly limited instruction normalization:
external calls/tail jumps become checked helper roles, and the internal branch
becomes its instruction index. The source's six-byte GOT call to
`drop_backtrace` replaces the target's five-byte direct call to `0x582ae20`.
The source has four actual RELA operands: that GOT call, two release GOT
operands, and `_Unwind_Resume` PLT32. Target release slot `0x64df4a0` resolves
via an actual relocation to `0x635de30`. Source LSDA's protected six-byte call
lands at +0x2e; target's five-byte call lands at +0x2d. Both are cleanup-only.

This instruction comparison is **not normalized byte identity**. No relocation
placement, padding, truncation, masks or transplanted code is used. Original
body bytes, lengths, hashes, RELA entries, LSDA rows and selected producer
instructions are retained in `observations.json`. The source is a standalone
probe with external helper contracts, not a new crate or an integrated runtime.

## Replay and controls

From the repository root, with rustc 1.95.0, Python, Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-012-i3911-transport-rebuild-diagnostic-drop/replay.py
(cd research/work-items/RE-012-i3911-transport-rebuild-diagnostic-drop && sha256sum -c MANIFEST.sha256)
git diff --check
```

Replay requires no arguments, authenticates the complete target, decodes real
FDEs, checks full-body disassembly and actual relocations, recompiles twice
sequentially, and compares regenerated observations exactly. Transient objects
and the test executable live under ignored `work/diagnostic-drop-replay/`.
Only the newly authored Rust tests execute; captured code is read statically.
`--record` is an explicit maintenance option for regenerating observations.

The Rust test exercises nine tag words with normal and forced-unwind helper
returns (18 cases). Values include 0, 1, 2, 3, 255, u32::MAX, u64::MAX,
`0x100000002`, and `0x200000000`: high bits neither manufacture nor suppress
the low-word match. It verifies exact call order, addresses, release size/mode,
exception propagation, layout and untouched message/table fields. Stubs record
calls without freeing or dereferencing synthetic message pointers. These are
constructed boundary controls, not captured runtime fixtures. Structural
comparison rejects a one-bit change at **each of 72 target byte positions**
after bypassing the whole-artifact digest, plus four source relocation
redirections. No corruption is applied to the actual artifact.

## Verification, assumptions and remaining gaps

`make doctor` passed. `make verify` failed before these edits in
`verify_packets.py`: `Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs`.
The unrelated failure was preserved and not repaired or bypassed. Focused replay,
manifest verification and `git diff --check` passed; see `verification.txt`.
Full suite/catalogue checks are assigned to the coordinator. No inventory or
literal interpretation changed, so `make reproduce` was not applicable.

Overlap review included connect-tag-origin, connect-dispatch-abi, TCP formatting
helper packets and checkpoint delegated-cleanup. The latter already recovers
the distinct 80-byte owned-message destructor `0x4ecddc0`; it is not recredited.
The address-seed catalogue is empty. Both poll functions remain extent mismatches.

The producer link assumes valid nonaliasing buffers, valid coroutine state,
normal constructor return, and SysV preservation across intervening helpers.
The standalone destructor assumes uniquely owned readable storage and a
nonunwinding release helper. Neither allocation/release nor nested backtrace
cleanup is independently reconstructed here. Full constructor CFG, all error
producers, arbitrary invalid memory, whole-poll unwind/state invariants,
original source types/crate partition and linked ELF identity remain open.
The object layout is recovered for this path, not asserted as stable Rust ABI.
Next: resolve the remaining connector tag-2 producer tables, then compare the
complete connect poll with its helper and unwind dependencies bound.
