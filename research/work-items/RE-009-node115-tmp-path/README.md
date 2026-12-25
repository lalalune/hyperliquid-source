# Node 115: base::fu::tmp_path (0x1502f90), unmatched same-extent candidate

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only; the node is never executed. Issue 3910 (storage part p01). Component: foundation
(the base::fu file helpers next to it are registered there by RE-009-node115-file-utils).

## Result (partial)

The rebuilt tmp_path has the target length (915 B), the same 217 instructions in the same order and the
same frame (0xc8). It is NOT equal: 10 bytes outside relocation fields differ. They are the encodings of
one register permutation in the inlined fallback ensure_dirs (node 115 keeps the fallback directory as
ptr=rbp, len=r13; the rebuild uses ptr=r13, len=rbp). 790/915 bytes are raw equal, the 29 relocation
fields cover 116 bytes, and 26 of them resolve to the expected registered windows (the other three are
the STATIC_CONFIG GOT slot and its Once force vtable and location). The window is registered as an
"unmatched same-extent candidate".

ensure_dirs from the same build is a control: equal outside relocations to 0x15020f0 (210 B, 6/6
relocations bound). That extent is already registered by node115-fp-storage-checkpoint-parent-15020f0
and gets no credit here.

## What the code does (observed)

format!("{}/{}/{}", STATIC_CONFIG.tmp_dir, "tmp", name) (template c0 01 "/" c0 01 "/" c0 00 at
0x440e47, "tmp" at 0x465a0e), then ensure_dirs inlined: the parent of the path as &str (the whole path
when there is no parent or it is not UTF-8), the first-party is_dir 0x1500a60, else
DirBuilder { mode: 0o777, recursive: true }.create and the anyhow error closure 0x1500b90. On error it
formats "/tmp/{path}" (template 05 "/tmp/" c0 00 at 0x438859) and runs ensure_dirs again; it returns
the fallback if that works and the first path otherwise, dropping both errors.

## Source change and what it shows

The only change from RE-009-node115-file-utils base/src/fu.rs is in ensure_dirs:

    let parent = parent_dir(path);
    let dir = parent.unwrap_or(path);

in place of the one-statement form let dir = parent_dir(path).unwrap_or(path). With one statement,
dir is live (MIR StorageLive) before the parent is computed, so it cannot share a stack slot with the
Components and to_str temporaries; the frame is 16 B larger and the function is 948 B. That reason is an
inference from an LLVM stack-coloring dump; the sizes themselves are in offline.log. With two statements
the length matches.

variants/*.rs are the other source forms tried (each replaces fu.rs from "fn parent_dir" up to
"fn is_rmp"); their sizes and diff counts are in offline.log. None changes the register permutation.
Not established: which source or build detail decides it.

## Reproduce

    ./build.sh OUT
    python3 match.py --object OUT/release/deps
    python3 match.py --verify

--verify needs no build. It exits 0 when match.json reproduces, the control is equal and tmp_path is
NOT equal. offline.log holds the recorded output of these commands, the normalised objdump diff and the
variants. Names other than the error messages are chosen here, as in RE-009-node115-file-utils.
