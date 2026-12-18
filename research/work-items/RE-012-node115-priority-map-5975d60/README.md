# RE-012 #3927 | Gossip priority map visitors at 0x5975d60 and 0x599d880

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Reference 53d516ec0e. Static comparison for node-runtime.
The two generic L1Map methods belong to foundation, as do 0x4dab910,
0x4dacc40 and the visit_map precedent 0x596e8c0. No gate change.

## Evidence

The priority decoder calls the map reader 0x4dab910. The latter calls
the object visitor from 0x4dabb59 and the sequence visitor from 0x4daba01.
The [comparison](census.py) checks those direct calls and all four FDEs
against the target. Coordinates are ELF VAs. The following counts use
complete STT_FUNC bodies, with no alignment padding.

| Role | Start..end | FDE | Raw equal | Outside relocations | Fields | LSDA |
| --- | --- | --- | ---: | ---: | ---: | --- |
| Object | 0x5975d60..0x5975fbe | 0x1392c48 | 557/606 | 550/550 | 14 | 28 B at 0x3dbe24 |
| Sequence | 0x599d880..0x599d9f8 | 0x1396a44 | 348/376 | 344/344 | 8 | 16 B at 0x3ddaf4 |
| Growth, support | 0x5962620..0x5962684 | 0xfbad40 | 95/100 | 92/92 | 2 | absent |
| Pair, support | 0x525cf50..0x525d259 | 0x1338558 | 666/777 | 665/665 | 28 | 64 B at 0x39c480 |

At 0x5975dfb and 0x5975e96 the object visitor calls 0x5ab1510 and
0x525a510. The sequence visitor calls 0x525cf50 at 0x599d8ed. Its pair
decoder reaches the same two readers. The key model is the single
externally tagged variant Ip(Ipv4Addr) and the index is usize. See
the [priority reader](../RE-012-node115-priority-json-5260b00/README.md)
for the variant, IPv4 and integer expectations. Nonempty objects with a
plain IP key fail in the probe. The object visitor's presence alone
does not imply those keys work. Tagged pairs succeed in the probe.

Both loops append 16-byte rows. The calls at 0x5975eb4 and 0x599d918
use 0x64ebe70, which relocates to 0x5962620. The latter doubles the
capacity with a floor of four, calls 0x5963650 and uses slot 0x64df498
on failure. The visitors call 0x4dacc40 at 0x5975f34 and 0x599d97f,
converting its empty option into a JSON error via 0x4fb4000 and the
13 bytes `duplicate key` at 0x9385ec. See the separate
[constructor comparison](../RE-001-node115-alt-l1map-bulk/README.md).
The growth and pair comparisons receive no new windows.

## Implementation and comparison

[Build](build.sh) uses the repository's
[Wave 4 workspace](../RE-001-node115-foundation-small-map-json-wave4/README.md)
and [SmallMap](../RE-002-node115-elf-json-small-map/README.md) with one
concrete pair type. The locked serde 1.0.229 derive feature is enabled.
The visitor source is unchanged. The key crate also instantiates push
so the growth symbol is shared. The release profile has four codegen
units, checked overflow, optimization level 3 and ThinLTO.

Two independent clean builds produce the same symbols, bytes, relocations,
CFI and LSDAs. [Raw records](census.json) and [object bodies](bodies.bin)
are in table order. Each 4-byte PC32, PLT32 or GOTPCREL field has addend
-4. Every target displacement must resolve to its listed destination.
The replay follows indirect slots, checks constants and applies the
existing read.rs location rule (597:9 in the probe, 570:9 in #115).
It checks FDE lengths, ranges, augmentation lengths, CFI instructions
and LSDA bytes. The CIE backlink, initial PC and LSDA pointer depend
on placement. The personality slot resolves to 0x5cad7b0. No complete
CIE or executable equality claim. Both visitors are relocation-qualified,
zero are raw equal. The comparator rejects 1,859 individual byte flips,
including operand changes, and eight shortened or extended inputs.

Two compilation choices isolate the visitor bodies. With default import
policy the generated sequence loop reloads the length even though the
extent is 376 bytes. The object body is 608 bytes. Allowing LLVM to
import noinline functions exposes the growth argument's noncapture
property. Without a boundary on the constructor it also folds away the
copy of the Vec passed to build, giving 589 and 359 bytes. The probe
uses black_box on a shared reference to that argument inside the
unmeasured constructor. This keeps the argument copy. These are probe
choices. Neither the flag nor the barrier is attributed to #115.

The forced imports produce LLVM diagnostics about unavailable external
functions including malloc and sdallocx. Cargo exits zero and saves the
objects. The link step uses true. No probe executable is claimed. The
same build's map reader (1,746 vs 1,732 bytes) and constructor (2,542 vs
408) remain unequal. Their other registered models use stand-in types.
Callee identities here constrain call targets without proving their full
behavior, data, allocator or unwind closure. The owning component's full
denominator is unknown.

### Separate typed constructor build

[typed.sh](typed.sh) adds the Ip variant and usize to the existing MIT
L1Map library probe. This build uses the actual constructor, without the
visitor probe's barrier. [Replay](typed.py) and [raw models](typed.json)
check six previously registered FDEs, using the same typed row throughout.

* The 408-byte constructor at 0x4dacc40 has the exact object-body digest
  of the registered stand-in. It matches 383 bytes raw and 380/380 outside
  seven operands. The comparison at 0x4daccc9 tests the 64-row threshold.
* Its call at 0x4daccf4 reaches the tree builder 0x5157d00 (341/375 raw).
  The ring shrink at 0x5809e50 matches 309/334 raw.
* Both 0x4dacd81 and 0x5157e19 call 0x53f01f0. The two compiled
  insertion sorts give one identical 159-byte body, raw equal. In
  particular 0x53f023e and 0x53f0241 swap bytes before comparing the
  32-bit keys. This constrains ordering beyond the constructor's equality
  test. IPv4 addresses are consistent with this order.
* The long sorts use slots 0x64e8508 and 0x64e5290 respectively.
  Each matches 245/276 raw. They call different routines at 0x4f5e640
  and 0x4fa33b0. Replay binds each separately.

The two clean library builds agree. All 1,828 single-byte mutations and
12 length changes fail. These are additional comparisons only, with
no duplicate registrations. The typed cross-check includes complete code
and its 40 operands. It does not compare exception metadata for these six
support functions. The visitor and constructor builds are separate.

## Reproduce

Run from repository root with rustc 1.95.0 and offline vendored sources.
The [tests](tests.rs) use synthetic TEST-NET addresses and the ordinary
constructor without the optimization barrier. No captured code runs.

```sh
p=research/work-items/RE-012-node115-priority-map-5975d60
bash "$p/build.sh" work/v9a >work/v9a.log 2>&1
bash "$p/build.sh" work/v9b >work/v9b.log 2>&1
bash "$p/build.sh" work/default9 default >work/default9.log 2>&1
bash "$p/build.sh" work/transparent9 transparent >work/transparent9.log 2>&1
bash "$p/build.sh" work/vtest9 test
python3 -B "$p/census.py" --builds work/v9a work/v9b --controls work/default9 work/transparent9
python3 -B "$p/census.py"
bash "$p/typed.sh" work/typed9a
bash "$p/typed.sh" work/typed9b
python3 -B "$p/typed.py" --builds work/typed9a work/typed9b
python3 -B "$p/typed.py"
objdump -d -Mintel --start-address=0x5975d60 --stop-address=0x5975fbe artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x599d880 --stop-address=0x599d9f8 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build command to refresh the exports.
[Offline output](offline.log) includes compiler diagnostic counts.
Next check whether the same library build can preserve both visitors
and the typed constructor together.
