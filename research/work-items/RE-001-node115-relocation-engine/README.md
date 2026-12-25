# RE-001: one tool for the last relocation fields of registered node #115 windows

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Used by #3911 (transport), #3912 (action-wire), #3913 (fees) and #3917 (bridge).

## Question

Many registered windows equal #115 except in four-byte relocation fields. Which destination does each field have, does the
operand allow it, and how much of it can be known without reading the field?

## Method

`engine.py` works on one packet directory. `--select` pins the registry rows and the evidence it will use. `--write` and
`--check` need only the packet, the evidence files it names and #115.

1. **Predict.** The compiled source, the ELF import tables, other registered windows and constants give a destination for a
   field whose record names a symbol or a constant. The window's own bytes in #115 are not read in this step.
   - `plt`, `got-import`: the symbol is an import; the stub or `GLOB_DAT` slot follows from `.rela.plt` / `.rela.dyn`.
   - `window-symbol`: another registered window is the compiled body of the same mangled symbol.
   - `peer-symbol`: a field of another registered window names the same prebuilt, non-generic sysroot or jemalloc function.
     Generic code is excluded: it is compiled once per codegen unit, so another caller proves nothing.
   - `got-…`: the same, through the `R_X86_64_RELATIVE` slots that hold that function.
   - `jump-table`: one table in `.rodata` reaches the compiled block offsets, or has the length of the bounds check, at least
     three different entries and only instructions of this window.
   - `unique-constant`: the compiled bytes, source location or pointer record occur at one address.
   A symbol whose body occurs several times in #115 predicts the body, not the address. Such a field counts as read.
2. **Read and judge.** The body is decoded with capstone. The field must be an operand its relocation type can sit on. Its
   destination is computed from the instruction's end, so an addend that belongs to a section symbol does not matter.
   Calls and code pointers must reach an unwind function start or a `.plt` stub; GOT fields a slot of `.got` with a dynamic
   relocation; jump tables instructions of the window; thread-local offsets the TLS block. Compiled constants must be there.
3. **Fill.** An accepted field gets the bytes #115 holds. The opcode bytes a psABI relaxation rewrites are derived from the
   source instruction and compared. No other byte changes. A field that fails a rule keeps its source bytes and stays in the
   record with the reason. If a prediction is refuted, the source is another instance of the function: then no field of that
   window is filled and `--apply` leaves its registry row alone. `contradicted.json` in a packet (`{window id: {offset: reason}}`)
   keeps single fields open whose compiled value another packet has already shown to differ from #115.
   `skipped.json` (`{window id: reason}`) leaves out whole windows, such as a copy whose source has another text; `packet.json` lists them.

Each field record is `[offset, type, addend, operand address, final destination, class, basis, check]`. `basis` is the
prediction rule or `read`. For read fields `check` names weaker support: `constant`, `body` (one of several copies of the
named function), `peer` (up to three other windows with the same body all reach the same address) or `table`.

Rows that reuse a compiled body often drop its symbol names. The engine takes them from the other windows with that body, with one
exception, added after the first use: two instances of a generic function can have equal bytes and call different instances, so a row
whose evidence names its own compiled function takes generic names only from windows with the same function. Before that, ten of the
twenty `eip712drv::digest` wrappers of action-wire (`RE-005-i3912-eip712-digest-wrappers`) were refuted by the `encode_eip712` instance
that a different wrapper, 0x46e2460, calls. The rule changes no name of the transport packet, whose four refuted windows stay refuted.
`--select` also passes over rows that already equal #115 in full.

A generic function is compiled once per codegen unit, and two units can give it different code. The first version knew only the
windows with exactly the recorded symbol, so it refuted the call at 0x4704a00+172 (fees): the evidence names `next_element_seed` for
(User, FeeUserState), which was registered at 0x1de5450 (1,117 bytes), and #115 calls 0x3f79910 (1,104 bytes). That window is
the same function from a build with another serde_json version; only the crate hash in its symbol differs
(`RE-004-fees-user-json`, which also names this call). Witnesses now list such windows as `instances`. They take part in the prediction, so
a name whose instances differ predicts no address; a field that reaches one of them is `read` with the check `instance`.
Packets selected before this keep their witnesses and results. The same holds for a derived `core` trait method of a plain type, where
the source path names the function whatever its hash: `<Action as Clone>::clone` of action-wire is 0x3d17fc0 (5,039 bytes) and, as a
ThinLTO copy with other code, 0x51f5970 (4,942 bytes), which 0x51f9680+219 calls.
Selected windows count as such further instances too, though never as the only witness. An `instances.json` in the packet
(`{symbol: [[start, file, pointer, pointer to the naming text, text]]}`) adds windows whose evidence names the function elsewhere;
`--check` reads the text again and refuses one without the mangled name of the type. A text or label alone is no proof: the packet's README
gives the comparison in #115 for every such window.

## Limits

- A field with basis `read` is not rebuilt. Its bytes come from #115 under the owner's decision of 2026-12-17; the checks show
  that the destination is possible, not that the source names it. A wrong source instance passes unless one of its fields is
  predicted: in four transport windows only the name at +19 gave it away, while the message at +51, also a different one, had
  no recorded constant and would have been read without complaint.
- A jump table without a compiled table or bounds check is checked by its leading entries. The self-test counts tables for which
  a shift of eight bytes still reaches instructions.
- `OTHER_RELEASE` holds the one accepted difference in a pointed-to constant: `serde_json/src/read.rs` line 597 in objects
  built with 1.0.154 is line 570 in #115 (`RE-002-node115-deps-wave-json-version`). Such fields are counted by themselves.
- `--audit` compares destinations with the live registry, so its counts change as windows land.

`work/four/ENGINE.md` has the commands for each component; `engine.py --help` lists the options.
