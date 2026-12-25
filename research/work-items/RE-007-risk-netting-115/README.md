# RE-007 #3916 · Netting position writeback at 0x42040f0

Component `risk`, Linux x86-64 node #115. This packet compares one complete
first-party Rust function against `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source reference is `7f21f18d2f99514a8d8d5c84635931ecb883bada`. New
code is MIT. Field names and Rust types are inferences.

**The previous 987-byte candidate is now a 988-byte relocation-qualified
match.** Both Rust builds emit all 215 instructions of the target window,
including the same call-frame program. The unplaced object body in
`body.bin` agrees on 939 of 988 bytes and 932 of 932 outside the compiler's
14 four-byte relocation fields. Binding those fields to the checked target
destinations yields 988 equal bytes. Five direct dependencies still differ
in size. Only the unplaced caller is proposed for registration.

## Reproduce

Use the repository root on Linux x86-64 with the target present, Rust
1.95.0 (LLVM 22.1.2), Python 3.12, Capstone 5.0.6 and pyelftools 0.32.
The Boat run used one Cargo job. The script uses a temporary directory
under `work/` and runs only newly compiled Rust fixtures. It reads the
captured ELF statically. Cargo uses the repository's offline dependencies
and the `src/node115-risk-leverage-update/Cargo.lock` with SHA-256
`8ae586942611fcd5c43707838d99d2b9ca7f2f2e308930210bd95918636d72cb`.

```sh
p=research/work-items/RE-007-risk-netting-115
mkdir -p work
python3 -B "$p/replay.py" >work/netting-115.log
diff -u "$p/offline.log" work/netting-115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--write` refreshes only `body.bin` and `records.json`. Standard output
records the build flags, static checks, raw bodies of matched windows,
hashes and fixture results. Two complete invocations produced the same
log and records.

## Evidence

The target FDE covers ELF VAs `[0x42040f0,0x42044cc)`, file offset
`0x42030f0`. The 2,946-byte caller at `0x4472010` calls it at `0x447255b`.
`replay.py` reuses the earlier [target checks](../RE-007-risk-netting-update/store_check.py)
and adds instruction checks for entry layout, old values, the stack argument,
commit order and notification tests. All 14 calls or RIP-relative operands
are accounted for. The caller's CIE and CFA program agree byte for byte.
Neither side has a personality or LSDA.

* An occupied entry saves the size at row +16 and divisor at +4. The tree
  value stride is 64. The deque stride is 72 including the key. A miss
  calls the default leverage helper, checks the partition and asset index,
  loads a 32-bit table ID and inserts the default. Both saved values are
  zero on this path.
* The four references supplied via the stack feed price, delta, floor and
  cap. A temporary 64-byte position goes to the call at `0x42043b1`.
  Tag 2 in the 72-byte result jumps to the clearinghouse unwrap at
  `0x42044bf`, ahead of the position and cash stores. A new default has
  already been inserted. No rollback is visible within this function.
* Four 16-byte stores at `0x42043f4..0x4204403` precede the balance store
  at `0x4204407`. The size update receives the count at book +32. The
  subsequent leverage call requires a non-null observer at context +24
  and either zero old divisor or a changed divisor. The caller copies
  the 20-byte key before that final pair of tests.

## Implementation and comparison

[writeback.rs](writeback.rs) handles occupied representations in place,
initializes a vacant slot lazily, commits a successful transition in a
separate inline scope, then updates size and leverage. [create.py](create.py)
assembles the existing MIT [connected table model](../RE-007-risk-netting-update/resolve.py)
with the current quantity module, a shared checked deque lookup and the
writeback. The position keeps a 32-bit divisor. The leverage notification
accepts a value copy of the key and checks its divisor before writing it.
The built-in table initializer and quantity alert sink remain models.

The old typed source still gives 987 bytes after resolving its moved
quantity import. The new source without GVN hoisting yields 993 bytes and
216 instructions. The selected build uses `-O -Coverflow-checks=yes`, 16
codegen units and LLVM `-enable-gvn-hoist -gvn-hoist-max-depth=4`. It
shares the returned index load at caller offset +0x140 across both tree
insertion outcomes, while keeping the original occupied paths separate.
These flags reproduce this window. The original build options are unknown.

[records.json](records.json) retains raw difference offsets, destinations,
unwind data and the full extent and SHA-256 of every direct definition.
Two builds compare bodies, original relocation symbols, data and unwind
before omitting path-dependent symbol hash suffixes in the report.
The caller mask comprises seven PLT32 calls, four PC32 data references
and three GOTPCREL panic calls, all with addend -4. The bounds literal
agrees. The three source Location records differ from the target files
and coordinates. Their pointers and both target panic slots were checked
separately. Placement uses those observed target bindings.

| Direct callee | Rust bytes | Target bytes | Same build |
| --- | ---: | ---: | --- |
| Entry 0x3cd25c0 | 995 | 995 | 963/963 outside 8 fields, equal unwind |
| Default leverage 0x420adb0 | 412 | 409 | Unequal extent |
| Tree insert 0x3708e80 | 321 | 315 | Unequal extent |
| Deque insert 0x4546900 | 277 | 277 | 253/253 outside 6 fields, equal unwind |
| Transition 0x448bc30 | 3513 | 3317 | Unequal extent |
| Size update 0x4206f70 | 406 | 404 | Unequal extent |
| Leverage update 0x44831a0 | 745 | 851 | Unequal extent |

## Results and limitations

The replay rejects edits at all 988 individual source and target byte
positions, both one-byte shifts, all 14 binding and addend changes and
CIE/CFA edits. Masking alone accepts exactly the 56 operand-byte changes.

The model passes 6,300 table cases and 8,758 occupied writebacks against
the earlier arithmetic specification. The latter exclude 1,386 inputs
outside the tested mode and nonzero-divisor domain and ignore four padding
bytes after the table ID. Fresh and retried insertions cover lengths
0, 63, 64 and 65 with real size and leverage notifications. The new
[boundary cases](boundaries.rs) check invalid metadata, a wrapped deque,
an occupied hit with missing metadata, rejection before commit, closure
and a size conversion panic after the row, cash and count commits.

These fixtures exercise the reconstruction. Target execution, propagation
beyond the panic boundary, transitive callees, original data identity and
whole-ELF equivalence remain open. No progress gate or helper registration
is requested. The next question is whether the 3,317-byte transition can
retain the caller ABI while matching its overflow and division paths.
