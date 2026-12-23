# RE-002 #11388 · Node #115 genesis timestamp extensions

Component evm, private reth-chainspec dependency, i11388-b. Independent MIT
Rust and static analysis. Reviewed main bf0aa906413e5f939677e90712503e713629347f.
Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF VAs, ends exclusive.

## Question and issue assessment

Does Amsterdam actually participate in genesis construction, and what does it
write compared with Shanghai and Prague? The supplied lalalune #11388 remains
valid in scope. Only bincode-fork of the eight is present as a crate under src.
The checklist predates the registered builder and receipt assembler in
research/byte-windows/{evm-i11388-chainspec-builder,evm-rpc-i11388-receipt-assembler}.json.
No hosting query was made. The catalogue seed list is empty.
[Builder comparison](../RE-002-i11388-chainspec-builder/README.md) explicitly
leaves the header maker open. [Insertion study](../RE-002-node115-dep-forks-reth-chainspec-proof/README.md)
shows the builder uses only the Paris prefix of a joined string and its
studied constructor requests through Cancun. This packet finds two real
Amsterdam consumers inside the callee. Support does not establish activation
on that constructor path or a private deviation from an upstream revision.

## Static observations

The FDE index and raw .eh_frame PC-relative start and range agree for
[0x5bccf90,0x5bcd9e5) and [0x5bcd9f0,0x5bce4c1). Call 0x5bcd167 uses
RELATIVE slot 0x64ec230 to reach the latter. RDI output and RSI genesis are
saved at stack +0x78 and +0x28. For the four lookups below the comparator
uses imported memcmp and a length tie break. The two final LEAs point
to 0x45a5c5 with length nine. Their equal edges reach different blocks.

| Key | Equal edge destination | Stack | Output tag | Inferred field |
|---|---|---|---|---|
| Shanghai | 0x5bcdc47 | +0x50 | +0x27c | withdrawals root |
| Prague | 0x5bcde97 | +0x48 | +0x2be | requests hash |
| Amsterdam | 0x5bcdfe7 | +0x18 | +0x2df | block access list hash |
| Amsterdam | 0x5bce0fb | +8 | +0x30 | slot number |

Each hit compares the word at value cursor -8 against 6 (absent).
Otherwise tag 4 and unsigned genesis +0x310 >= cursor word are combined
with AND. Misses clear the flags, with the final flag pre-cleared at
0x5bce02f. Empty tree clears all four at 0x5bcdc76..0x5bcdcac.
Three byte tags precede 32-byte payloads. The Amsterdam payload reuses
the two halves from 0x457d80 also stored at output +0x80 and +0x90.
The slot has a full word tag followed by zero. See offline.log for exact
payloads, PCs and controls. Names follow the offsets in
src/hl-node/src/checkpoint_root/hyper_evm.rs and the builder model.
The Rust model collapses both Amsterdam queries assuming a stable schedule.
Absent payload bytes are ignored.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0 (59807616e).
No downloads. Only the independent probe runs. The script supplies
--edition=2021 -Copt-level=3 -Clto=thin -Coverflow-checks=yes to rustc +1.95.0.

```sh
set -e
p=research/work-items/RE-002-node115-i11388-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/i11388-b.log
diff -u "$p/offline.log" work/i11388-b.log
```

make doctor passed. make verify failed before edits at the existing
tools/elf_index.py packet digest mismatch. Full checks and catalogue
integration remain centralized.

The replay compares extracted tag, condition and payload rules against
Rust on 5,184 inputs including equality, signed boundary, u64 maximum,
mixed schedules and missing keys encoded as tag 6. Four isolated SETcc
mutations each produce mismatches. Two store mutations fail operand checks.
This is a static comparison of selected decoded instruction sequences with
manual dataflow between them. It assumes resolved map entries and normal
returns. It excludes tree traversal validation, London, Cancun, state root,
unwind, other callers and linked code comparison. No registerable byte
window or gate credit. The upstream base and cause of the reported 14-line
source shift remain open.
