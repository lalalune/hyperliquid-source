# RE-001 #3906 · FirewallEntry field order in the JSON state reader

Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored serde_json dependency. Static analysis
on the user-sets baseline plus [epoch-default](../RE-001-foundation-epoch-default/).
Can the IPv4 map value reader be distinguished from the other copy of
this layout, and which field does the sequence branch consume first?

## Observations

The .text FDE and header agree on the entry at 0x1eb4400. The exclusive
end is 0x1eb4cf0. Direct calls at 0x1dbc667 and 0x1ddd96c reach this entry
from 0x1dbc5d0 and 0x1ddd790. The record description at 0x64227d8 points
to "struct FirewallEntry with 2 elements". The Expected vtable at 0x6425290
resolves through +24 to 0x29b0290, whose LEA at 0x29b029b loads the
20-byte "struct FirewallEntry" at 0x46590f.

| Literal | Sequence call | Map call | Reader | Size |
|---|---|---|---|---|
| allowed at 0x5d3e40 | 0x1eb46ea | 0x1eb47c2 | 0x1e3e5e0 | 473 |
| name at 0x45a108 | 0x1eb472c | 0x1eb4901 | 0x1e41b20 | 352 |

Four cleanup sites at 0x1eb4c89, 0x1eb4c99, 0x1eb4ca9 and 0x1eb4cb9
call the same 90-byte function at 0x1d92710.

## Interpretation and controls

The [model](stage.py) derives Deserialize for allowed as bool followed
by name as String. It roots the value through an IPv4 map. Reversing
only those two fields gives 2515 bytes for the same symbol. The inferred
order concerns sequence input. The object branch dispatches by name.

Two builds agree across all 16 post-ThinLTO state objects. The [replay](census.py)
compares the full 2288 bytes, with 2041 raw equal and 2032/2032 equal
outside 64 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
It checks the linked destinations, GOT entries, resume PLT, Expected
tables and literal bytes. CFI instructions and all 160 LSDA bytes agree.
Panic path prefixes differ, and the read.rs location is line 597 vs
570 in the ELF at column 9.

The only other FDE passing the layout mask starts at 0x526af20.
Its value calls reach 0x525f900 and 0x525ffc0. The raw log retains its
destination vector. Only 0x1eb4400 is registered. Redirecting a bool
read to the string reader or the Expected table to 0x6420058 passes the
mask and fails the full comparison. The checker rejects truncation,
extension, a one-byte shift and all 18,304 single-bit mutations.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(LLVM 22.1.2), Python 3.12.3, pyelftools 0.33 and GNU binutils.
Use fresh directories. No execution of the captured ELF or probes.

```sh
set -eu
d=research/work-items/RE-001-foundation-firewall-entry
for i in a b; do
    taskset -c 0-4 bash "$d/build.sh" "work/firewall-$i"
done
taskset -c 0-4 bash "$d/build.sh" work/firewall-neg --reverse
python3 -B "$d/census.py" work/firewall-a work/firewall-b work/firewall-neg >work/firewall.log
cmp work/firewall.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1eb4400 --stop-address=0x1eb4cf0 artifacts/node/115/hl-node
```

Use --write on the comparison to regenerate census.json and bodies.bin.
Register once on the base with `python3 -B "$d/register.py"` and `make catalogue`.

## Remaining gaps

Of 15 distinct direct function symbols excluding the PLT, 14 agree
outside their own fields, including both readers and the Result cleanup.
The peek_error helper at 0x1d75420 has 102 bytes vs 207 compiled.
The caller types, indirect callees, transitive relocations, unwind
personality and whole-ELF placement remain open. No additional credit
for callers, helpers or twins. No gate change.
