# RE-001 / #11362 / #3929: owner of 0x1850600

**Assign this extent to `exchange`: the first-party Exchange map-deserialization
visitor, instantiated with the local MessagePack reader.** The structural name
`Exchange Deserialize visitor::visit_map` is an inference from the exact facts
below, not a recovered symbol. Serde's generated visitor owns the type-specific
field dispatch; rmp-serde supplies the inlined reader/MapAccess operations. A
panic Location naming rmp-serde does **not** establish rmp-serde as the source
owner of this entire 60,709-byte body.

- Sole target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Task: RE-001; worker 05; issues #11362 and #3929. No shared registry edits,
  source reconstruction, byte-comparison credit or component gate requested.
- Base and fetched-main revisions, tool versions and input hashes: `checks.json`.
- Coordinates are ELF virtual addresses; file offsets are recorded separately.
  ELF is read as data. No captured binary execution or network behavior tested.

## Evidence and ownership rule

1. `.eh_frame` record offset `0x3e20b0` describes
   `[0x1850600,0x185f325)`, 60,709 bytes. GNU readelf independently gives the same
   range (`frames.txt`). Capstone decodes all 13,304 instructions, with no leftover
   bytes. The prologue, full body hash, trailing bytes and 11 following INT3 bytes
   are recorded. This is an unwind extent plus decoded body, not a claim that all
   instructions are reachable or that cold helper closure is complete.
2. The sole accepted whole-`.text` E8/E9 incoming edge is
   `0x199cfcc -> 0x1850600`, inside FDE `[0x199ce60,0x19a2806)`.
   For a freshly read marker `0x80..0x8f`, that caller masks the low nibble and
   branches through `0x199cf8c`; it constructs reader-pointer/count arguments at
   stack `+0xbfa0/+0xbfa8` and calls this body with output at `+0x4060`.
   That is the MessagePack fixmap branch. The array branch goes elsewhere.
3. The same caller at `0x199d76b` references `0x641f220`. Resolving its ELF
   R_X86_64_RELATIVE pointer gives `0x457700`, length 32, exactly
   **`struct Exchange with 59 elements`**. This anchors the first-party type.
   The previously established local restore edge `0x1b45512 -> 0x199ce60`
   is rechecked in the witness instructions.
4. In the body, `r14` is set to table `0x4ac778` at `0x18507e4`. A successful
   field decode (tag 9) uses the returned byte as an index at `0x1850c48`.
   All 60 relative table destinations are validated instruction boundaries.
   Index 0 goes to `0x1850c51` and calls `0x1ac8460` at `0x1850c6c`.
   The same body references the exact five-byte `locus` name at `0x5cb18b`
   in its missing-field path. Its many other field names include `perp_dexs`,
   `spot_books`, `agent_tracker`, `bridge2`, and `staking`; their reference sites
   and data previews are recorded. These are Exchange-specific operations.
5. The field decoder call at `0x1850c29` uses slot `0x64e27b0`, whose RELATIVE
   addend is `0x347f020`. Its integer-field arm clamps indices to 59 and returns
   tag 9. The string-key path calls `0x2ba84b0` at `0x1852cd0`, stages its returned
   index and rejoins the same dispatch. The string matcher itself is not
   semantically reconstructed in this packet.
6. The source Location at `0x641f9b0` contains a relocated pointer to `0x43ca47`,
   length 61, line **621**, column **17**:
   `/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs`.
   Both references inside the body are retained, including the panic arm
   `0x185c13a..0x185c147`. It identifies reader dependency provenance, not the
   type-specific visitor's entire source ownership.

The allocation rule is to assign the type-specific generated visitor to its
first-party type/component (`Exchange` / `exchange`), and record serde generation
and rmp-serde reader use separately. This avoids assigning Exchange's 59-field
visitor to a dependency solely because inlined reader code retains a panic path.
The exact original qualified Rust symbol, source-file declaration/line of
Exchange, macro expansion spelling and compiler inline tree remain unavailable;
no exact `l1/exchange/*.rs` filename or source line is asserted.

## Calls and twin control

`measurements.json` preserves every call site and every RIP-relative reference
for the owner, its twin and its caller. The owner's 384 call instructions consist
of 290 direct, 76 RIP-indirect and 18 other indirect calls. RELATIVE relocation
addends are recorded for referenced slots. Other indirect targets and complete
callee semantics remain open. Raw ASCII previews are not string-length claims;
only explicitly length-validated slices are labeled as such.

The twin `[0x4827e70,0x4836b95)` has the same size and instruction count. Its sole
accepted E8/E9 incoming edge is `0x49da58c` in `0x49da420`. Neither body has an
R_X86_64_RELATIVE slot whose addend equals its entry. This does not exclude
computed calls, raw pointers or transfers outside the E8/E9 scan model.

The bodies differ at 2,169 raw byte positions. They become equal after masking
**only direct CALL immediates and RIP-relative displacements**; all branch bytes
are preserved, improving the older twin census's branch-masking limitation.
All 290 direct-call destination pairs and 415 RIP-reference pairs remain in the
record: only 1 direct-call pair and 189 RIP-reference pairs have equal targets.
This establishes repeated code structure, not helper/data equivalence, a common
instantiation type for the reader, or permission to transplant bytes.

## Prior work and current-main check

The residual twin census labeled the pair by its rmp-serde panic path; the
local Context packet traced the local reader through it. Neither established
this owner/instantiation distinction. See:

- `../RE-001-node115-residual-twin-classes/README.md`
- `../RE-017-node115-local-context-hardfork/README.md`
- `../RE-008-abci-state-fields-115/README.md` (Exchange field-pool context)

`checks.json` records a successful fetch and searches on that fetched main,
plus blob comparisons of the imported FDE parser and relevant prior evidence.
No merges, rebases, branch switches, pushes or prior-packet edits were made.

## Replay and checks

From repository root, with Python, Capstone and pyelftools installed:

```sh
python3 -B research/work-items/RE-001-i11362-w05-exchange-visitor-owner/replay.py
```

Default replay is read-only and compares regenerated measurements byte-for-byte.
`--write` regenerates only this packet's measurements. No inventory/cache input
is needed. Controls reject VA zero (unallocated sections), a one-byte target
mutation and entry+1 as an FDE start, and require all dispatch destinations to
be instruction boundaries. The full target digest is always checked first.

`make -j2 doctor verify` and `make -j2 reproduce` passed; concise outputs and
focused replay results are in `validation.txt`. Ghidra was unavailable and unused.
Full suite/catalogue validation belongs to the coordinator as instructed.
No implementation or runtime comparison was attempted. Next question: trace
all 59 field-index arms to typed child decoders and close indirect call/data
ownership; that remains outside this bounded owner assignment.
