# RE-002 #11363 Can String writers link to core formatting without patching the tail jump?

Foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base ed1170b26336743f8cad3f57c6a38f5f7b4e89c8.

## Evidence

Change types: non-ui
Proof of change: chrono-writer-relocations placed the external displacement separately and checked the target addend. This replay links the writer CGU and the actual core ThinLTO definition together. At ELF VA 0x150bab0 the wrapper moves RDX to RCX and RSI to RDX, loads the table at 0x63fc0b0 into RSI and jumps via 0x64df6f0. Each of the six table+40 relocations returns to its own wrapper. The common GOT slot and RELATIVE at 0x135060 resolve to 0x1680500. Inside core the indirect calls at 0x1680575, 0x16805c4 and 0x1680666 remain argument dependent.
Test results: Two independent builds and links agree. Six 19-byte wrappers and one 448-byte core FDE match in full without masks. Propose only two outside-text windows, 8 GOT bytes and 24 relocation bytes. Four endpoint flips fail. Moving core by 16 preserves caller, core and GOT bytes but changes the RELATIVE addend.
Runtime logs: records.json preserves compiler relocations, hashes, linked bodies, tables, dynamic records, FDE rows and negative link. Window offsets index decoded linked.hex.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, binutils 2.42, rustc 1.95.0 and bundled rust-lld 22.1.2. Use the existing chrono-writer-relocations glue.rs and release dependency directory under their existing licenses. Compiler and linker options are in replay.py and the imported compile_object. No captured executable runs.

```sh
make fde-index
d=research/work-items/RE-002-node115-data-objects/writer-core-format
python3 "$d/replay.py" work/target/assets-fees-book-jem/release/deps >work/core-format.json
cmp work/core-format.json "$d/records.json"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Observed VAs constrain placement. The trial link determines the slot offset within the synthetic GOT. Other methods and unrelated dynamic entries are outside this comparison. No additional text credit or full gate requested. Next compare the separate core string slice failure format objects and their users.
