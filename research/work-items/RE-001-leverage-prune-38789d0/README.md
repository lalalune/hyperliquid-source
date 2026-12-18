# RE-001 #3906 · When does the tree iterator remove an asset entry?

Foundation allocation, rust-alloc dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 09c885f002 plus [the spot extraction comparison](../RE-001-tree-prune-38777b0/).
The predicate resembles the [isolated risk check](../../../src/node115-risk-leverage-default/src/main.rs).
Here it occurs inside a complete ExtractIf step with its own register
allocation, cursor, tree removal and return convention.

## Reproduce

Use fresh ignored output names at the repository root. Only Rust objects
are built. No node, visor or probe executes. See [build.sh](build.sh)
for exact flags and [offline.log](offline.log) for versions and hashes.
The build uses rustc 1.95.0, its sysroot and the checked-in assets source.
It adds a PartialEq derive to Leverage in a temporary copy of the MIT
[assets probe](../RE-004-i3908-perp-and-spot-meta-wave2/assets_wave2.rs).

```sh
p=research/work-items/RE-001-leverage-prune-38789d0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" leverage-a
bash "$p/build.sh" leverage-b
python3 -B "$p/census.py" work/leverage-a work/leverage-b
t=artifacts/node/115/hl-node
for pair in '38789d0 3878c66' '3cea900 3ceaca6' '35b5fe0 35b6303' '35b4890 35b4b90' '420adb0 420af49'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 "$t"
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append --write to regenerate the census. Register the one new range
with `python3 -B "$p/register.py"` then `make catalogue`.

## Evidence

ELF VAs, exclusive ends. At 0x3ceab26 the caller passes the output and
iterator, then repeats until the returned dword at +8 is 2. At 0x38789f0
the iterator takes the cursor pointer, clearing its slot. The walk
reads length at node +0x322 and climbs via +0x2c0 and +0x320.
At 0x3878a79 it scales the index by 64. If the words at row +0x10
and +0x30 OR to nonzero the row survives. Otherwise it loads the key
from node +0x2c8 + 8*i and the metadata pointer from capture +8,
then calls 0x420adb0. The tag and +4 dword must match. Tag one
additionally compares the +8 word. A match reaches 0x3878bd6, decrements
the count and calls 0x35b5fe0 at 0x3878c02. The iterator writes 72
bytes and restores the next edge. Exhaustion writes tag 2.

## Implementation and comparison

[Independent probe](state.rs) interprets the two tags as Cross and
Isolated. The leverage names follow the assets reconstruction. The
meaning of the two zero-tested words and first capture word is open.
The 20-byte user reference is a layout model. The iterator never reads
the user bytes. Moving the leverage copy before the zero tests reproduced
indexed loads at 0x3878a9c..0x3878aaa. Copying after the tests in an
earlier probe emitted a separate address addition.

| Complete range | FDE record | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x38789d0..0x3878c66 | 0xe329cc | 655/662 | 654/654 |
| 0x35b5fe0..0x35b6303 | 0xddcfb4 | 795/803 | 795/795 |
| 0x35b4890..0x35b4b90 | 0xddce64 | 712/768 | 712/712 |

[Root source bytes](bodies.bin) and [records](census.json) retain the
caller, target bytes, helpers, masks, destinations and unwind records.
The two root PLT32 fields at +0xe5 and +0x233 are four bytes each with
addend -4. Tracking calls leaf removal twice. Leaf PC32, PLT32 and
GOTPCREL operands are checked as in the spot probe, including the
memmove import, panic data, Locations and balancing destinations. CFI
instructions and extents match with no LSDA. Controls reject a shift,
both length changes, a bit flip in each byte and a call redirected to
leaf removal. The --cfg tail build checks +0x38 in place of +0x30,
changing only byte +180. With default leverage and only the +0x30
word nonzero, the target keeps the row and that control would remove it.

## Results and limitations

One new relocation-qualified iterator, zero raw-identical bodies. No
additional credit for any helper. The single-crate control's 409-byte
default-leverage function differs at 56
unmasked positions, including a direct call where the node uses the GOT.
Putting the tier lookup and types in an rlib, exposing asset_info and
compiling the default-leverage method in the iterator crate reproduces
all four bodies in one ThinLTO build. The default-leverage helper at
0x420adb0..0x420af49 (FDE 0xe89750) matches 397/397 bytes outside
three fields and reproduces the CFI. This split is an experiment. The
original crate boundaries remain unknown. The verifier
checks GOT 0x64e6dc0 to 0x3c43150, unwrap and the target Location
l1/src/perp_meta.rs:163:38. The source Location differs. The existing
assets probe uses a stand-in for the tier lookup. Neither its behavior
nor the deeper balancing bodies, dynamic imports, CIE placement, whole
data layout, vtables or whole-program identity are established here.
No gate change. Next compare 0x3cea900 with both the ring and tree paths
and the transition below 32 entries.
