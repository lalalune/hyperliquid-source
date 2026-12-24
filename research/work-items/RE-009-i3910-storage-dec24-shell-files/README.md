# RE-009 #3910: file and shell helpers 0x15024a0, 0x15028f0, 0x1505a50, 0x1535fd0 (3,104 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. Four complete `.eh_frame` FDEs:

| Window | Bytes | Function (inferred name) |
| --- | ---: | --- |
| `0x15024a0..0x15026d1` | 561 | write bytes to a temporary file, then move it to the destination |
| `0x15028f0..0x1502b78` | 648 | copy a directory with `cp -R` or `cp -al` |
| `0x1505a50..0x1505b69` | 281 | create an empty file unless it exists |
| `0x1535fd0..0x153661e` | 1,614 | run one shell command and wait for it |

- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  rustc is called directly; anyhow 1.0.86 and shlex 1.3.0 come from `src/*/vendor`. No Cargo.lock, no registry crate.

## Question

[RE-001-node115-p06-ensure-dirs](../RE-001-node115-p06-ensure-dirs/README.md) and
[RE-001-node115-p06-zip-inner](../RE-001-node115-p06-zip-inner/README.md) left the two writers with a register swap
and a tail call that #115 does not have, and used a stand-in for the shell runner. What source gives these bodies?

## Observations

- All bytes outside 114 relocation fields are equal in the four windows. Every call and GOT destination was read
  from #115 and is the function the packet names; string operands without relocations are equal byte for byte.
  Operands that themselves hold relocations are listed as `unchecked_data` (statics, Locations, function pointers).
- The runner formats `shell_rs_out/<word>`, uses the command unchanged if it contains `2>&1`, rejects one that
  starts with `(` or ends with `)`, and otherwise appends `> /dev/null 2>&1` or `> <file> 2>&1 && rm <file>`.
- The callers of `0x1505a50` and `0x15024a0` pass a pointer in the next free argument register that neither body reads.

## Inferences from the build controls

- `ensure_dirs` binds the parent and fills in the path with `get_or_insert`. `parent.unwrap_or(path)` matches the
  standalone `0x15020f0` but swaps two registers in each inlined copy. Other spellings may give the same code.
- The unread argument is a `#[track_caller]` Location. It survives in `0x1505a50` only if the shell wrapper passes one too.
- `0x1505a50` passes `&Vec::new()`; a literal empty slice adds a tail call (295 B).
- `wait_inner` binds the argument vector before the block that runs the command. Inside the block the code is the same,
  but the last error call then gets another landing pad than in #115.
- `Shell::new` is not `#[inline]`; the exit status test is bound to a local before the branch on it.
- The allocator shim must call `_rjem_*` symbols. With `malloc`, which LLVM knows, the runner keeps a value in a
  register that #115 reloads from the stack.

With the same source `0x15020f0` (210 B) and `tmp_path` `0x1502f90` (915 B) are also equal outside relocations.
Their windows are registered elsewhere, `0x1502f90` as an unmatched candidate; this packet does not change them.

## Not matched

`mv` (`0x1502da0`) and the two file tests are stand-ins and differ from #115. All names are inferred.
`searches` and the callers in `main.rs` only keep functions out of line; they are not recovered code.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-shell-files
    python3 -B $p/verify.py --self-test --rebuild        (about a minute)
    python3 -m unittest tests/test_storage_i3910_dec24_shell_files_115.py

`--self-test` rejects 32 one-bit changes and one shifted relocation, and checks E8/E9 destinations and FDE extents.
`--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output; the
source controls must not match. `offline.log` is one run. Bodies are unlinked: destinations are checked, not placed.
Unwind records are compared in [RE-009-i3910-storage-dec24-unwind](../RE-009-i3910-storage-dec24-unwind/README.md) and
[wave 3](../RE-009-node115-storage-4of4-dec24-unwind-wave3/README.md). No gate changes.
