# RE-010 #3925 Vault user-state record writers

Vaults, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0c37eee980 plus RE-010-i3925-vaults-vec-time and RE-010-i3925-vaults-states.
Static ELF VAs, ends exclusive. MIT changes to the independent Rust harness.
No captured or rebuilt executable run.

## Question and evidence

Can the nested record on the 72-byte pair path be reconstructed beyond
the previous six-qword size witness? Two Rust code generation variants
account for three distinct .text FDEs, **3,277/3,277 bytes after placement**.
The second variant has two masked hits. Count each physical interval once.
The existing borrowed writers and generic pair writers receive no credit here.

| Pair call | State interval | Borrowed record | Vault parent | Tuple element | Before raw | Outside slots |
|---|---|---|---|---|---:|---:|
| 0x2287cb8 | 0x28baab0..0x28baeef | 0x28baef0 | 0x28b9990 | 0x2295300 | 995 | 995/995 |
| 0x41bd1c8 | 0x44a7740..0x44a7b87 | 0x44a7470 | 0x44a6a20 | 0x41d3bc0 | 1011 | 1011/1011 |
| 0x5316fb8 | 0x4d7f960..0x4d7fda7 | 0x4d7f3b0 | 0x4d7e5d0 | 0x5323f90 | 1029 | 1011/1011 |

The owned writers emit an outer four-field record and a two-field record
under o. Immediate byte stores supply o, f and b. The f path emits 0xcb
and the byte-swapped first qword. The b and n paths pass qwords at +8 and
+16 to unsigned and signed writers respectively. The v and l values start
at +24 and +36. The first copy passes the Time name to an out-of-line
routine. The other copies form stack references for collect_str. These
observations agree with the borrowed layout in
RE-001-i3925-vaults-rmp-serializers-wave1. Balance and Net are inferred
newtype names. The source names, exact time type and financial semantics
remain unknown. The initial plain u64/i64 experiment produced 1149 bytes,
hoisting both loads and saving the b value around reserve calls. Derived
newtypes delay the loads. bn.patch keeps the Time wrapper out of line,
bni.patch permits inlining. Both use the original locked dependencies.

## Independent placement and controls

check.py selects the single record call from each Wave 20 pair writer
(0x2287b80, 0x41bd090, 0x5316e80). It derives the unsigned destination
from that pair and checks agreement with a separate 319-byte tuple
element. The tuple element supplies the signed destination. The parent
supplies write_str, the time path and reserve, selected by distinct callee
extents. The pair also calls that reserve. RIP-relative references in the
borrowed record select unique addresses for n, v, l and where applicable
Time by matching the compiler's literal bytes. The placement algorithm
does not use the state writers' own displacements. The selection of
witnesses followed inspection of the target, so this is a reproducible
layout inference.

The original rustc sections are object-1087.bin and object-1095.bin.
Before placement the only masks are four-byte PC32 and PLT32 operands
with addend -4. Applying S + A - P to 11 literal and 54 call slots leaves
zero masks. Each result in bodies.bin occurs once in .text. records.json
retains both comparisons, sites, destinations, raw differences and hashes.
Every unmasked low-bit flip, +8 slot shift, single-byte truncation and
+1 perturbation of a predicted destination fails. The linked Rust harness
has the same 24-byte CIE. Each 76-byte FDE matches after recomputing
the backward CIE distance at +4 and PC-relative start at +8 using target
section coordinates. No LSDA, indirect call or vtable operand in these
writers. The global unwind index and section placements remain open.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0 (59807616e, LLVM 22.1.2), release opt-level 3, overflow checks,
ThinLTO. Run at repository root with locked crates cached and fresh output
directories. The two builds per variant must agree including unwind records.

```sh
base=research/work-items/RE-001-i3925-vaults-vault-rmp-serialize
p=research/work-items/RE-010-i3925-vaults-vec-time
q=research/work-items/RE-010-i3925-vaults-states
d=research/work-items/RE-010-i3925-vaults-records
for mode in bn bni; do
  for i in 1 2; do
    dir=work/$mode$i
    mkdir -p "$dir"
    cp -r "$base/harness" "$dir/"
    (cd "$dir/harness" && git apply "../../../$p/time.patch" && git apply "../../../$q/map.patch" && git apply "../../../$d/$mode.patch")
    CARGO_TARGET_DIR=$PWD/$dir/out RUSTFLAGS="-C save-temps" \
      cargo +1.95.0 build --offline -j5 --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$dir/harness/Cargo.toml"
  done
done
python3 "$d/check.py" work/bn1/out work/bn2/out work/bni1/out work/bni2/out
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate the binaries and records. Use --register for
the vaults shard writer and then run make catalogue.

## Remaining gaps

offline.log reports callee VA, compiled size, native size and differing
unmasked offsets (None for unequal size). All three reserve bodies and
both collect_str bodies match outside their own relocations. The 532-byte
0x41c6610 differs at +283, +287 and +288. Both other strings, all six
integer callees and the 172-byte time wrapper differ in extent here.
These comparisons cover direct calls only. No gate requested. Next
resolve the 0x41c6610 differences and check transitive call destinations.

## Replay blocker

The focused test_vaults_i3925_relocations_115.py failed at line 55
during registration. On 0c37eee980 the shard already lists the old
0x23c7d60 record ahead of 0x28675e0. The original placed.bin begins
with 0x28675e0. Appending new windows cannot restore the old order.
Main resolved this independently in RE-001-i3925-vaults-relocations/
census-order by sorting the original inputs by packet and record index.
The rebased replay uses that fix and reproduces all 113 records, 357
placements and the original byte stream. No local replay changes needed.
