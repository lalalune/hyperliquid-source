# RE-009 · #3910 · Restore linkage and checkpoint diagnostics

Component `storage`. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations below are linked ELF virtual addresses. Field offsets are decimal.

## Evidence

Change type is non-UI. Four existing windows cover 3,662 bytes. The two
197-byte functions have **different Rust inputs** despite identical code
before linking. The error while reading JSON formats a `String`. The
height writer's error formats a borrowed string. [load.rs](load.rs) is the
independent reader diagnostic. The other probes come from
[checkpoint-savep](../RE-009-node115-checkpoint-savep/save.rs) and
[restore-mode-dispatch](../RE-009-node115-restore-mode-dispatch/hub.rs).

| Start | Role | Raw equal | Outside RELAs | Fields | Placed equal | FDE / LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x422ebf0` | JSON reader error | 154/197 | 149/149 | 12 | 197/197 | 48 / 36 |
| `0x422f320` | Height writer | 770/834 | 762/762 | 18 | 834/834 | 84 / 52 |
| `0x422f670` | Save error | 155/197 | 149/149 | 12 | 197/197 | 48 / 36 |
| `0x44681e0` | Restore dispatch | 1,981/2,434 | 1,978/1,978 | 114 | 2,434/2,434 | 84 / 204 |

[records.json](records.json) retains raw Rust code, differences, symbol and
field lists, helper failures, disjoint instruction witnesses, unwind bytes and
input hashes. [placed.bin](placed.bin) concatenates the four compiler bodies
after placement, in table order. [offline.log](offline.log) records build
excerpts and static replay results. No captured executable or linked probe ran.

The height writer's 18 placements come from
[pair A](../RE-009-node115-i3910-pair-a/). This replay checks its Rust body,
placed bytes, call chain and complete exception metadata. For the other
three functions the checker uses 40 restore and six shared diagnostic
bindings per diagnostic from [Wave 4](../RE-009-i3910-storage-relocations-wave4/).
It resolves the remaining 74 restore and six fields per diagnostic here.
The reader's previous [copy comparison](../RE-001-node115-exact-copy-registration/differing.json)
used a partially placed save error template. Its 189/197 raw count has a
different baseline. All counts above start with zero-valued RELA fields.

## Field predictions

[restore.py](restore.py) reads the Rust ELF symbols, relocation types and
addends. At offset `k` the signed little-endian value is `S + A - (start + k)`.
`S` is a predicted symbol, GOT slot or PLT entry. PC32, PLT32 and GOTPCREL
each occupy four bytes. The usual addend is −4. An addend of +20 accesses
the LazyLock state 24 bytes after its base. All 156 fields account for 624
code bytes. No mask remains in the placed code comparison.

* Calls at `0x422e644` and `0x422e99d` reach the reader diagnostic. Its path
  formatter at offset 19 agrees with both callers and the adjacent I/O
  diagnostic `0x422eb70`. The generated 20-byte formatter uses the owned
  string layout. The save error uses a 19-byte borrowed formatter shared
  with the MessagePack error at `0x422f740`. Both formatter bodies match
  outside their own relocation. Offset 51 selects the respective unique
  format strings at `0x434554` and `0x44e417`.
* Offset 39 uses the config reader's JSON Display slot. Compiler siblings
  bind the report and I/O drop at 61 and 114. Seven 103-byte destructor
  templates survive masking. Only `0x42327b0` calls the same I/O drop,
  selecting the target for offset 179.
* The callers at `0x3915ed5` and `0x434bb4f` reach restore. Its call at
  `0x446878f` reaches the height writer, whose call at `0x422f606` reaches
  the save diagnostic. The directory and file copy GOT slots are the
  unique dynamic relocations to the independently observed helper entries
  `0x15028f0` and `0x1505de0`. Their own directory and file predicate edges
  agree with separate preflight and reader witnesses.
* The unique `cp_checkpoint_height` leaf and its RELATIVE pointer anchor
  the adjacent application Location records. Relative order comes from
  the compiler labels. The touch Location belongs to `base/src/fu.rs`
  and has a separate witness in `0x4468b70`. This predicts placement under
  a layout assumption. Nine application filename and source position
  tuples differ from the probe. The two sysroot tuples match exactly.
* The preflight's LazyLock references agree on base and state. Four tables
  and the initializer match their raw sections. The checker records all
  ten dynamic pointers and their compiler roles. In particular the error
  table immediately follows the formatting-error table and has the unique
  RELATIVE to the eight-byte anyhow destructor. Pointer destinations are
  checked observations. Their helpers retain separate proof obligations.
* The 16-CGU build supplies the 40-byte owned descriptor drop. Among 68
  masked templates just two reach the separately identified BTreeMap drop
  `0x3932230` and the expected allocator. Choosing the closer start to
  restore predicts `0x44e4920`. This is a layout inference. The other
  viable copy `0x3d13a40` fails the actual call comparison.

## Exception checks and limits

The checker decodes `.eh_frame_hdr` to find each FDE. It places the common
32-byte CIE using the unique personality slot and checks FDE, CFI, landing
sites, filters and 328 bytes of LSDA including padding. LSDA addresses are
predicted by adjacency to separate FDEs at `0x422eb70`, `0x422f030`,
`0x422f740` and `0x44680f0`. The two diagnostic LSDAs have identical
contents. Swapping them fails the FDE comparison. Restore at 16 CGUs has
the same code but four extra terminal DW_CFA_nop bytes. At two CGUs its
full FDE matches. Nothing is trimmed from a target comparison.

Tests reject all 156 one-byte binding shifts, eight alternate destinations,
both LSDA substitutions and a low-bit flip at each of 3,662 code and 624
distinct exception-metadata byte positions. Two separate builds produced
identical object records. A further rebuild with updated local sources
changed private names and a source-object CIE back-reference. Both placed
code and exception bytes stayed identical. For replay across checkout
roots only, the comparison indexes distinct private symbol names in order
of occurrence, drops their unstable hash and label suffixes and compares
the source CIE by its content in place of its offset within the object.
All symbol selection and linkage checks use the original names first.

Unresolved helper bodies include the 173/209-byte I/O destructor, the
two-CGU restore probe's 246/40-byte owned drop, marker 406/403, stub
writer 169/834 and ensure error 108/115. Its 61-byte home Display also
differs beyond the fields. Separate existing templates support several of
these bindings. The probe does not establish a common complete link,
transitive helper equivalence, all application data, publication behavior,
or storage-wide identity. No new registry windows or gate changes.

## Reproduce

From repository root on Linux x86-64, use rustc and Cargo 1.95.0,
cached locked dependencies, Python 3.12, Capstone 5.0.7, pyelftools 0.33
and GNU binutils. Use fresh output directories.

```sh
p=research/work-items/RE-009-i3910-restore-placement
d=$(mktemp -d -p work restore-placement.XXXXXXXX)
sha256sum artifacts/node/115/hl-node
nice -n 19 bash "$p/build.sh" "$d/first"
nice -n 19 bash "$p/build.sh" "$d/second"
nice -n 15 python3 -B "$p/restore.py" "$d/first" "$d/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two original Linux builds used `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Replay included the later pair A records. The additional build overlaid the
updated local storage sources from `f053d12440ee1c1aeb76a8a7a464dbfeac297aa8`
on that base. Build settings and Rust frontend arguments are in
[build.sh](build.sh). The recording option `--write` requires identical
unmodified records from the two builds. Normal replay only reads the packet.
