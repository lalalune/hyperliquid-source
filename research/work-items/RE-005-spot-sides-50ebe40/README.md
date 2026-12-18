# RE-005 #3912 · SpotDeployAction SideMap at 0x50ebe40

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f. Can the array model established for the owned
outcome writer also resolve the same-sized negative result in the
[SpotDeployAction writers](../RE-005-i3912-spot-deploy-rmp/)?

## Evidence

ELF VAs. Both MessagePack SpotDeployAction FDEs (0x5386ff0 and
0x5388950) call the single .text FDE [0x50ebe40, 0x50ec10d) at
+851. [offline.log](offline.log) records both E8 encodings. Both
compiled 6,483-byte callers qualify outside their own fields and
name this function at relocation +852. Here 0x50ebe56 requests
128 bytes, 0x50ebe8c and 0x50ebf22 call 0x50ba9f0 and the PC32
field at +533 selects the seven bytes SideMap at 0x91b3d1.
The Token writer matches all 253 bytes outside its own fields.

## Implementation and comparison

[build.py](build.py) copies the MIT RE-010 harness and action crate,
reuses just the payloads.rs and vote_global.rs hunks of the older
probe and changes the generic pair to [T; 2]. The current reference
already wraps RegisterToken2.spec. Moving Token into the cancel
module is a codegen choice. The field model in deploy.rs instantiates
SideMap with Unvalidated<Token>. Restoring the tuple gives the same
717-byte length but 500 fixed differences starting at +19.

Two clean builds agree on the [unplaced object body](bodies.bin)
and [18 fields](census.json). One qualified, zero raw matches.
651/717 bytes equal directly and 645/645 outside PLT32, PC32 and
GOTPCREL fields of width four and addend -4. [census.py](census.py)
checks destinations and the five dynamic slots. The object contains
multiple frame candidates of this length. Select the one referring
to the symbol section via .rela.eh_frame. All 14 decoded CFI rows
match and all nine call sites and 64 LSDA bytes agree at 0x38d338.
The comparator rejects each single-byte change and both length changes.

All compared local callees qualify. The two Content drops at 0x5b20290
and 0x50f0be0 have separate target identities. Allocator bodies and
_Unwind_Resume, transitive relocations, complete frame encoding,
original type names and whole-program layout remain open. No vtable
operand identified. No caller, helper, twin or gate credit. Next
compare neighboring Content field helpers for boxed newtypes.

## Reproduce

From repository root, Linux x86-64, Python 3.12, pyelftools,
binutils 2.42, GNU patch and Rust/Cargo 1.95.0. The locked offline
release harness uses two codegen units, ThinLTO and saved objects.
Fresh output directory. Neither target nor probe runs.

```sh
p=research/work-items/RE-005-spot-sides-50ebe40
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --no-show-raw-insn --start-address=0x50ebe40 --stop-address=0x50ec10d artifacts/node/115/hl-node
python3 -B "$p/build.py" work/s72
python3 -B "$p/census.py" work/s72 >work/scheck72
diff -u "$p/offline.log" work/scheck72
python3 -B tools/byte_window_overlaps.py
```

Use `--write` to regenerate the packet data and `--register` to
register via register_census_delta and byte_windows_io in
fp-action-wire.json. Run `make catalogue` and `make verify catalogue-check`.
