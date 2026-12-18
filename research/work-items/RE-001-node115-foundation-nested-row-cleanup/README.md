# RE-001 #3906 · Nested map row cleanup on visitor errors

Foundation, rust-alloc. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1960058ee1. Can the same Rust build explain the six
out-of-line vector cleanups called from sixteen sites in the visitor
lane? Scope is the Vec element drops only.

## Evidence

ELF VAs with exclusive .eh_frame FDE ends. The replay scans direct
calls in the 422 FDEs starting in [0x372eed0, 0x377cfe0).
[census.json](census.json) lists the sixteen sites and each parent,
including 0x374429c in the Bole visitor and 0x3753940 in the
stream rows visitor. These are partial incoming xrefs.

| FDE | Outer stride | Ring stride | Tree step | Unwind row drop | Raw |
|---|---:|---:|---|---|---:|
| 0x3da33b0..0x3da3504 | 80 | 40 | 0x39077c0 | 0x3d94ee0 | 320/340 |
| 0x3da48c0..0x3da49f4 | 64 | 48 | 0x3904b80 | 0x3d837f0 | 288/308 |
| 0x3da5ec0..0x3da5ff4 | 104 | 32 | 0x3905690 | 0x3d96000 | 289/308 |
| 0x3da66a0..0x3da67d4 | 56 | 16 | 0x3908620 | 0x3d843c0 | 288/308 |
| 0x3da7270..0x3da73c4 | 72 | 48 | 0x3904b80 | 0x3d8b1b0 | 320/340 |
| 0x3da79d0..0x3da7b04 | 56 | 48 | 0x3904b80 | 0x3d88030 | 288/308 |

Each loads a count at +16 and skips the walk for zero. At +0x43
the cursor advances by the outer stride. The NEG overflow case
selects a tree, consistent with a high-bit niche in the ring capacity.
The other arm skips a zero capacity and passes the scaled size to
the function at 0x635de30 through slot 0x64df4a0. In particular the
two 56-byte rows differ in both their scale and their cursor. Unwind
uses the row drop in the table, _Unwind_Resume via 0x63f0a50 and a
cleanup panic through 0x64df4c0. The complete compiled CIE and FDE
comparisons exclude the personality reference, CIE reference, PC and
LSDA pointer. All six 28-byte exception tables agree byte for byte.

## Implementation and comparison

The MIT harness models the observed ring/tree choice with VecDeque
and BTreeMap and retains both row and iterator drops. Keys and padding
are layout models. No nominal type attribution follows. Two clean
rustc 1.95.0 builds produce six distinct post-ThinLTO functions.
Zero raw-equal bodies, six relocation-qualified, 1,793/1,912 raw
bytes and 1,792/1,792 outside 30 four-byte PLT32 or GOTPCREL fields
with addend -4. [offline.log](offline.log) and the census preserve
hashes, raw differences and all bindings. The replay rejects a
one-byte shift, opcode flip and each changed displacement.

The LLVM inline instruction cost of 7 is a probe choice. With the
default cost at opt-level 3 the functions occupy 918 to 966 bytes.
At opt-level 2 all sizes match but the ring data pointer loads after
the size calculation. At 0x3da79d0 the target loads it first at
+0xb2. [controls.log](controls.log) retains all six negative pairs.

## Reproduce

Use fresh paths at the repository root. Linux x86-64, rustc 1.95.0
with LLVM 22.1.2, Python 3.12 with assertions, pyelftools, Capstone 5
and GNU c++filt. The locked offline build uses ThinLTO, overflow
checks, 16 codegen units and v0 names. Only compiler and static
analysis outputs are read. Neither binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-nested-row-cleanup
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/clean28-$i"; done
python3 -B "$p/compare.py" work/clean28-{1,2} >work/dropverify28.log
cmp "$p/offline.log" work/dropverify28.log
for i in default opt2; do bash "$p/build.sh" "work/ctrl28-$i" "$i"; done
python3 -B "$p/control.py" work/ctrl28-{default,opt2} >work/dropctrl28.log
cmp "$p/controls.log" work/dropctrl28.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Register with census.py
--register and run make catalogue.

## Remaining gaps

All six row drops agree outside their own relocation fields in this
build, without recursive destination verification or new credit.
The tree step at 0x39077c0 spans 958 vs 938 bytes. The three other
steps have the right extent but 766 to 770 differing non-relocation
bytes. Next compare branch order in dying_next across consuming
iterator uses. Allocator and panic implementations, vtables, other
data, exact build flags and linked identity remain open. No gate change.
