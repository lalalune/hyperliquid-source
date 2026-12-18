# RE-001 #3906 · FirewallIps MessagePack extension sequence

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9a7dff5d02. What accounts for the sequence visitor at 0x27e5f40
when FirewallIps already has map and ordinary sequence readers?

## Observations

The complete FDE is [0x27e5f40, 0x27e6283). The two call sites at
0x2c7ea96 and 0x2c7f1e2 reach 0x26a3cb0, the reader examined by
RE-009-node115-abci-config-readers. Its reference at 0x26a3f71
selects the 11 bytes FirewallIps. At 0x26a3f87 it calls 0x17bf280.
There are two distinct paths.

* The call at 0x17bf2b4 goes to 0x1b94970. The latter reaches
  0x279bc80, 0x27fcfe0 and 0x27ce3c0. All three and JSON readers
  0x27aed00 and 0x27f6420 call 0x2dab4d0.
* At 0x17bf470 the reader sets a state byte to zero. Its call at
  0x17bf47f reaches the visitor here. The visitor compares state with
  two at 0x27e5f73. It calls the same 0x2dab4d0 at 0x27e5fa4.
  Its growth slot 0x64e6718 resolves to 0x5962770. The paired
  calls to 0x2779e40 clean up 40-byte rows.

The two failure readers 0x26473f0 and 0x263c100 reference 0x6436190.
The word at +24 resolves to 0x26a13d0, whose formatter references
`a tuple of size 2`. The compiled vtables, their relocated methods and
the formatter literal agree. At 0x641ccb0 the 24-byte short-read
descriptor agrees including length 27, final word 37 and the relocated
string. The duplicate-key literal is at 0x5f7454.

## Model, comparison and limits

The MIT wave5 SmallMap visitor uses the IPv4 key and String/bool
entry model from RE-001-node115-foundation-l1-map-serde-visitors.
Wrapping the map as a newtype supplies an rmp_serde ExtDeserializer
instantiation. This accounts for separate tag and byte-slice errors.
The failure paths do not demonstrate a successful extension decode.
Field names, entry meaning and original Rust types remain inferred.
A three-unit trial matched both rejection helpers, builder and vector
drop but missed the outer visitor. Eight units reproduce the full
visitor twice.

One relocation-qualified body. 772/835 raw bytes and 771/771 outside
16 four-byte PC32, PLT32 and GOTPCREL fields with addend -4 agree.
Replay checks CFI, 40 LSDA bytes, linked destinations and both data
references. Two shifted starts and four code edits fail matching.
The two error-reader substitutions and every displacement increment
pass masking and fail binding. offline.log retains exact differences.

The failure readers, tuple formatter, growth and vector drop qualify
separately. The eight-unit builder measures 596/448 compiled/target bytes.
Two fresh three-unit builds reproduce the entire builder at 0x2dab4d0,
410/448 raw and 408/408 outside ten fields. Replay checks its CFI,
exception table, the key comparison at +40, threshold 64, both deallocation
references and the tree and sorting calls. This separate context does not
establish joint identity. No helper or sibling credit. Next compare
the tree constructor at 0x23af180. Allocator, deeper
calls, other vtables, full data and ELF identity remain open. No gate
change.

## Reproduction

From repository root on Linux x86-64 with rustc 1.95.0, Python 3
with assertions, pyelftools, Capstone and GNU c++filt. The script uses
two locked offline release builds per profile with ThinLTO, v0 symbols and saved
objects. No probe or captured executable runs.

```sh
p=research/work-items/RE-001-node115-firewall-ext-27e5f40
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/firewall-replay.log
cmp "$p/offline.log" work/firewall-replay.log
python3 tools/byte_window_overlaps.py
```

Initial capture uses firewall.py with the eight-unit then three-unit
release/deps paths and --write. Registration uses RE-008-alt-state-decoders/census.py with
--packet "$p" --register followed by make catalogue.
