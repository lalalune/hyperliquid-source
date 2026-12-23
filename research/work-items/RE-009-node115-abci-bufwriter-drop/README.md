# RE-009 #3923: buffered BLAKE3 writer drop, `0x41d4490`

- Component: `abci` (block execution and state), issue #3923.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Bounded question: does rebuilding Rust 1.95.0 `std` (16 CGUs, ThinLTO) also reproduce the 348-byte `BufWriter<blake3::Hasher>::drop` body at ELF VA `0x41d4490..0x41d45ec`? That interval is already closed by [RE-009-i3923-abci-root-leaf-drop](../RE-009-i3923-abci-root-leaf-drop/README.md) with the prebuilt `std`; this packet is an alternate experiment on it.
- Claim status: **superseded alternate experiment, explicit extent mismatch**. No identity credit and no acceptance-gate change.

## Result

The earlier root-node packet established the target's `BufWriter` layout, BLAKE3 writer GOT slot, `WriteZero` message, and `bufwriter.rs:211:29` guard location. Its prebuilt-`std` probe emitted a 219-byte drop with `BufGuard` out of line. [RE-009-i3923-abci-root-leaf-drop](../RE-009-i3923-abci-root-leaf-drop/README.md) then reproduced the full 348-byte body with the prebuilt `std`, ThinLTO and 2 CGUs: a relocation-qualified 292/292 match outside relocations (292/348 raw), so rebuilding `std` is not needed to close this interval.

This packet uses the authenticated Rust 1.95.0 source archive, rebuilds `std` and `panic_unwind`, and compiles the independent `probe.rs` with opt-level 3, 16 CGUs, ThinLTO and overflow checks. Two clean offline builds produce the same 340-byte `BufWriter<Sink>::drop`. The guard drain is now inlined: the body contains both buffer moves and the slice-guard paths instead of calling the separate guard drop.

The result is **not equivalent** to the 348-byte target. The target calls `drop_in_place<std::io::Error>` at `0x41d456e` and retains a shared guard-cleanup landing pad. The candidate tail-jumps to its error drop and swaps the registers used for the writer pointer and written count. The eight-byte extent difference and those code-generation differences remain unexplained for this rebuilt-`std` probe only; the target interval itself is resolved by the canonical window. This packet therefore retains the candidate as alternate evidence with `comparison_mode: "extent-mismatch"` and `identity_credit: false`. The existing `node115-fp-abci-root-leaf-drop-41d4490` window remains the sole canonical registration for this interval: its aligned 348-byte candidate is a relocation-qualified 292/292 match (292/348 raw), and this unequal-extent candidate contributes no additional aligned-byte or raw-equal coverage. A second overlapping registration would double count the target interval.

A control that replaces the external BLAKE3 update with the prior always-full stand-in writer emits a different, larger body. This rejects the claim that any `BufWriter` drop with the same allocation layout reproduces the candidate shape.

## Evidence and reproduction

`records.json` retains target and source hashes, build identities, complete disassembly, symbol bindings, comparison status, and the negative control. `bodies.bin` contains the 340-byte candidate followed by the control body. `offline.log` is the raw Linux build/audit log. The captured node is only read as ELF data; neither it nor the linked probe is executed.

Provision the pinned source/cache using the existing RE-002 helper, then run from the repository root (the output directory must not exist):

```sh
python3 -B research/work-items/RE-002-node115-umodti3-source-build/build.py provision \
  --cache work/i3923-bufwriter-cache
python3 -B research/work-items/RE-009-node115-abci-bufwriter-drop/record.py \
  --cache work/i3923-bufwriter-cache --out work/i3923-bufwriter-drop --write
python3 -B research/work-items/RE-009-node115-abci-bufwriter-drop/verify.py
python3 -B -m unittest tests.test_abci_bufwriter_drop_115
(cd research/work-items/RE-009-node115-abci-bufwriter-drop && sha256sum -c MANIFEST.sha256)
```

The build commands after provisioning use `--offline --locked`. Toolchain: rustc/cargo 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`), GNU binutils 2.42, Python 3.12.3, Linux x86-64. Rust source archive SHA-256: `67b09138c8db96afc4bbfc69ea771ac9a091fd777698acb43f6dfd9fb7dea363`.

## Limits and next question

The `Sink` is a layout stand-in, not a reconstruction of BLAKE3 internals. The linked candidate bytes are retained only as an unequal-extent candidate; no relocation-qualified claim is made. The target's exact historical build invocation remains unknown. Superseded: the root-leaf-drop packet already shows the boundary that keeps the target's non-tail error-destructor call (ThinLTO, 2 CGUs, error-drop address taken through a generic accessor). The narrower open question is why 16 CGUs with a rebuilt `std` diverge from it. Full state-root field order, authenticated root fixtures, and the other uncompared `abci` functions remain outside this packet.

## RE-009 #3923 and #17906 · Error destructor replay

On 9ba6c1e4e05248ce874b84ffe4964b2d78688f4c the retained audit stopped
at the first extent check. The shared `require` helper validates the
message even on success. The packet supplied the integer 348. Its
diagnostics now use strings and preserve all 26 conditions.

The [offline recheck](extent-replay.log) at ec39f910469308f6145e1a5f5747680c676f1b2c
reproduced the native call at ELF VA 0x41d456e and the alternate jump
at linked VA 0x1c8ff. New controls swap just the opcodes while retaining
each displacement. Both substitutions fail, as do truncating the native
body and removing the candidate destructor symbol. This replays the
archived Rust comparison. It adds no build or identity claim.
