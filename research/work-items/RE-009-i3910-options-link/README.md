# RE-009 #3910 · RocksDB options retained by storage handles

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1a44c5446b56342ae2f52e78b93bf332fdf78dd0` with the staged
[family-link](../RE-009-i3910-family-link/) and
[home-placement](../RE-009-i3910-home-placement/) verification modules.

The question was which environment, cache and block cleanup copies belong
to the EVM Options drop at `0x3d92480`, and whether the same assignment
rules work for the database owners and their neighboring specializations.
The 19 registered dependency bodies all match after placing 126 compiler
operands. This resolves 65 remaining masks and 228 previously different
bytes. The measured code extent stays at 3,239 bytes. No new code ranges
are claimed.

## Measured windows

All addresses are starts. The [comparison](comparison.json) uses exclusive
ends and records every field and differing byte. Prior equal counts use
the earlier [Wave 3](../RE-009-i3910-storage-relocations-wave3/) or
[Wave 4](../RE-009-i3910-storage-relocations-wave4/) candidates, or the
original block helper sections. The Arc release and collector belong to
rust-alloc. The other 17 windows belong to rust-core.

| Start | Role | ET_REL equal | Prior equal | Placed | Fields | Prior masks | FDE / LSDA bytes |
|---|---|---:|---:|---:|---:|---:|---:|
| 0x1697ab0 | Retained vector | 152 | 168 | 172 | 6 | 2 | 104 / 28 |
| 0x1697b60 | Arc release | 333 | 381 | 409 | 20 | 8 | 84 / 56 |
| 0x169a880 | Optional block | 27 | 27 | 31 | 1 | 1 | 20 / 0 |
| 0x169ae80 | Retained options | 133 | 141 | 161 | 7 | 5 | 60 / 36 |
| 0x38fbf60 | ArcInner | 283 | 323 | 351 | 18 | 8 | 84 / 56 |
| 0x3d81c20 | Optional block | 27 | 27 | 31 | 1 | 1 | 20 / 0 |
| 0x3d92480 | Retained options | 133 | 141 | 161 | 7 | 5 | 60 / 36 |
| 0x452bc00 | Optional block | 27 | 27 | 31 | 1 | 1 | 20 / 0 |
| 0x45346c0 | Native block | 36 | 40 | 44 | 2 | 1 | 32 / 0 |
| 0x4534ac0 | Retained options | 133 | 141 | 161 | 7 | 5 | 60 / 36 |
| 0x563bed0 | ArcInner | 296 | 326 | 351 | 18 | 8 | 84 / 56 |
| 0x57d6b90 | Optional block | 28 | 28 | 31 | 1 | 1 | 20 / 0 |
| 0x57e2c00 | Native block | 38 | 41 | 44 | 2 | 1 | 32 / 0 |
| 0x57e2fe0 | Retained options | 139 | 145 | 161 | 7 | 5 | 60 / 36 |
| 0x57e55a0 | Descriptor vector | 197 | 215 | 221 | 8 | 2 | 104 / 36 |
| 0x5b09f60 | Optional block | 28 | 28 | 31 | 1 | 1 | 20 / 0 |
| 0x5b21a70 | Retained options | 139 | 145 | 161 | 7 | 5 | 60 / 36 |
| 0x5b23500 | Descriptor | 34 | 40 | 44 | 3 | 1 | 28 / 0 |
| 0x5b9ae60 | Collector | 612 | 627 | 643 | 9 | 4 | 76 / 40 |
| Total | | 2,795 | 3,011 | 3,239 | 126 | 65 | 1,028 / 452 |

## Independent placement

[The verifier](verify_options.py) blanks all 19 measured text extents and
the six earlier family-link extents simultaneously. It compares
predictions made with zero and 0xcc fills. The disjoint scanner rejects
reads of any intersecting function. The held-out starts, frame extents,
unwind data and ELF layout remain visible. This is a static reconstruction
at known addresses. The earlier placement scores enter only after the two
predictions agree. The verifier never reads the descriptor cleanup or
open_cf bodies to place their options peer.

* Four disjoint 161-byte options helpers match the compiler outside its
  seven relocations. All four use slot `0x64e2128` at field +28 and
  `0x64e2120` at +53, +94 and +135. The destinations at `0x5c41470`
  and `0x5c414a0` call the native environment and cache destructors,
  respectively. Both independent opens also use the cache slot. The conditional leaf reads the flag at +0,
  tests the pointer at +8 and tail-jumps to the cache slot after the
  final reference decrement.
* The +143 exception path in each of those four helpers calls the nearest
  earlier compatible optional block specialization. The observed pairs are
  `230ddf0 → 22f96c0`, `2abad80 → 2a92d10`, `2c9e5c0 → 2c81cb0` and
  `5a51180 → 5a39bf0` in hex. For erased bodies the candidate pool uses
  size and unwind shape, retaining the earlier family-link leaf as an
  alternative. Applying the same rule predicts `0x3d81c20` from
  `0x3d92480` and the other four measured options/block pairs. Normal
  and unwind vector calls at `0x38fe120` and the independent calls at
  `0x3dc2360` identify `0x3d92480` itself.
* Disjoint calls from `0x37befd0` and `0x543e5b0` pair the EVM and core
  opens with the two ArcInner cleanups. Dispatches from `0x29e2cf0` and
  `0x29e3dc0` reach the unique matching Arc frame. The vector immediately
  precedes the latter in text and in the frame table. The nearest options
  frame to the Arc release is `0x169ae80`. For the other two owners the
  nearest qualified vector calls the corresponding options cleanup.
  Map clear is the sole 255-byte template match at `0x5c40c00`. Map drop
  selects the nearest compatible variant among three 255-byte drops and
  one 965-byte inlined specialization. Each calls the native family handle
  destructor through `0x64e20a0`. The EVM path selects the 965-byte form.
  The core path selects a shorter form also called twice from `0x5a3e6f0`.
  This variation prevents claiming one globally linked compiler object.
* Both `0x57c6530` and `0x5828160` independently identify the descriptor
  vector and collector. Each descriptor is stepped by 64 bytes. The
  native options pointer is at +32. The cleanup uses the length or
  capacity word at +40 and allocation pointer at +48. Both descriptor
  release paths use `0x5b21a70`, as do the two calls in the disjoint
  vector at `0x5b26910`. The nearest compatible scalar descriptor to
  this options instance is `0x5b23500`. Of 35 disjoint reserve-template
  matches, the two neighboring callers `0x5b9aba0` and `0x5b9b0f0`
  select `0x5963a10`.

The [raw compiler sections](compiler.json) supply 43 PLT32 and 83
GOTPCREL fields. Each starts with a zero placeholder and uses the
compiler addend of -4. The verifier fills only these fields with
`S + A - P`, checks the instruction boundaries of every external direct
or RIP-relative operand, and writes [placed.bin](placed.bin) from the
computed bodies. The [listing](disassembly.txt) covers all 972 instructions.
The 94 disjoint operands from 31 functions and the [17 registered
peers](peers.json) supply supporting evidence only. Proximity assignments
are testable hypotheses. Compiler names and layout agreement do not
establish original source identity or types for folded specializations.

## Controls and data

The exact comparison checks both one-byte shifts, both truncated ends,
each individual low-bit mutation, both one-byte displacements of every
field, and 1,238 competing assignments. All fail as expected. The
[export checks](check_export.py) reject eight independent code, relocation,
unwind, name and alias corruptions. See [controls.log](controls.log).

The verifier places the CIE pointer and PC-relative text and exception
references at the observed frame addresses. It checks all frame and
exception bytes, both shared CIEs (56 bytes), and their corruption controls.
[The additional data](data.bin) contains 536 bytes only. Four FDEs at
`0x106a0f0`, `0x122334c`, `0x1365b90` and `0x13c420c` and their four
exception tables at `0x18d0a4`, `0x2d2b64`, `0x3b9be8` and `0x3fa374`
are the previously unregistered records. Already registered frame data
and shared CIEs receive no additional credit.

## Offline reproduction

The Linux build uses the existing
[native-hub-fold](../RE-009-node115-native-hub-fold/) linked fixture
and the public [family-open](../RE-009-node115-open-family-cleanup/)
probe. Only the latter supplies the collector and its reserve template.
The fixture lock predates node115-db's local shlex dependency. The
[private lock copy](Cargo.lock) adds that path package and disambiguates
the registry copy without changing any registry version. The alternate
local-hub-fold target has stale module paths and was excluded. An earlier
codegen profile produced matching Arc and ArcInner text with four extra
trailing DW_CFA_nop bytes in both FDEs. [The profile comparison](profile.log)
retains this negative result. Four codegen units for the hub and checkpoint
packages match both frames without padding edits.

[build.log](build.log) records the first clean build, including the
pre-existing shlex warnings. [linux.log](linux.log) records the offline
replay on an existing Linux x86-64 container with one low-priority job.
The replay uses the staged support modules, 18 hash-checked comparison
inputs and two fresh exports. Different build directories produced 19
renamed compiler labels. Only Rust hash suffixes, LLVM suffixes and the
anonymous label hashes in the disjoint map were permitted to vary under
a bijection. All code, numeric relocations, object groupings and unwind
bytes must match exactly. The independent [registry replay](registry.log)
also checks the 17 disjoint peer records.

Run from the repository root on Linux x86-64 with Rust 1.95.0, the locked
crate cache, clang, ar, nm, Python, Capstone 5.0.7 and pyelftools 0.33.
The empty native archives and unresolved-symbol link are for static object
inspection only. Do not run the inspection link.

```sh
p=research/work-items/RE-009-i3910-options-link
f=research/work-items/RE-009-i3910-family-link
d=$(mktemp -d work/options-link.XXXXXX)
bash "$p/build.sh" "$d/hub"
bash "$f/build.sh" "$d/family"
python3 -B "$p/emit_options.py" "$d/hub/objects" "$d/family/objects" >"$d/fresh.json"
python3 -B "$p/verify_options.py" --compiler "$d/fresh.json" --registry
python3 -B "$p/check_export.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For static replay with the checked-in export, run
`python3 -B "$p/verify_options.py" --registry`. Neither the node nor the
inspection binary was executed. Native runtime behavior, error injection,
complete caller and dependency closure, full link layout and whole-ELF
equivalence remain open.
