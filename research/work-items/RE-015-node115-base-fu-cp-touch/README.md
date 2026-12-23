# RE-015 · node 115 · base::fu cp (0x15028f0) and touch (0x1505a50): partial, not matched

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: foundation (base crate, base::fu file helpers next to ensure_dirs 0x15020f0 and tmp_path 0x1502f90).
Static analysis and offline Rust builds only; the captured binary is never executed. Issue 3909 (constants
part worker, taking leftover foundation-p01 functions). **No window is registered**: neither rebuild is equal,
and the lengths differ, so neither qualifies as a same-extent candidate either.

## What the code does (observed in #115)

**0x15028f0..0x1502b78 (648 B), reached through GOT slot 0x64e0a18** (callers 0x4468379, 0x44684dc, 0x4468700):
is_dir(src) through GOT 0x64e0928 (= 0x1500a60); when false, an error built from the template
"copy_dir_with_options {}" (0x438840) through LimitedDisplay (0x14ce760), format and anyhow msg (0x14cbdd0).
Then ensure_dirs(dst) inlined (Components::next_back, as_path, from_utf8, is_dir, DirBuilder 0o777 recursive,
error closure 0x1500b90). Then the four strings "cp" (0x465a0a), "-al" or "-R" (0x465a07 / 0x465a05, length
flag + 2), src and dst are joined by shlex (0x15b0450); a QuoteError goes to 0x14cca10; the joined String is
moved into a Shell with output byte 2 (Capture) and the Shell is passed by pointer to 0x1535fd0 (GOT 0x64e0a20),
after which the caller frees the command string.

**0x1505a50..0x1505b69 (281 B), reached through GOT slot 0x64e09e0** (11 call sites, for example 0x1692e90, which
passes a Location in rdx): is_file(path) through GOT 0x64e0950 returns Ok when true; otherwise ensure_dirs(path)
inlined as above, then 0x15024a0 (GOT 0x64e09e8) with an empty slice (ptr 1, len 0), the path and the incoming
Location in r8. So the function is track_caller and forwards its caller's Location.

## Source (inference; names are chosen here)

overlay/fu_cp.rs: cp(src, dst, hard_link: bool), touch(path) and a stand-in for write_bytes_to_file (its own body
is not compared). overlay/shell_run.rs: Shell::run(self) calling an out-of-line run_ref(&self) (stand-in for
0x1535fd0, not compared). The workspace is RE-009-node115-tmp-path (ensure_dirs with the parent lookup bound
first, the form that made copy_file 0x1505de0 match in RE-001-node115-p06-ensure-dirs).

## Result (observation, offline.log)

| function | node | rebuilt | instructions | note |
|---|---|---|---|---|
| cp 0x15028f0 | 648 B | 647 B | 149 / 149, same mnemonic at every position | frame 0xd8 and stack slots equal |
| touch 0x1505a50 | 281 B | 295 B | 83 / 78 | permutation plus a duplicated return block |

cp: the remaining differences are one register permutation. #115 keeps dst as ptr=rbp, len=rbx and the flag in
r14d; the rebuild has ptr=r14, len=rbp, flag in ebx, and the ensure_dirs fallback (dir) is r14/r13 in #115 against
r13/rbx. One instruction (cmp byte [rbp+0], 0x2f) needs a displacement byte with rbp, which is the 1-byte length
difference. This is the same kind of permutation that RE-009-node115-tmp-path records for tmp_path (0x1502f90)
and could not explain.

How the stack layout was made equal (offline.log, variants): with run(&self) called on the sh! temporary, the
Shell value shares a slot with the shlex result and the frame is 0xc8 (635 B). Passing the Shell by value into an
inlined run(self) that calls run_ref(&self) gives the separate Shell slot at rsp+0xa0 and the 0xd8 frame of #115.

touch: the same permutation (dir in r12/r13 swapped), and the rebuild duplicates the epilogue for the early
is_file return where #115 has xor eax, eax and a jump to the shared epilogue. Three source forms give the same
295 B.

Not established: which source or build detail decides the register assignment and the shared return block.
Codegen units 16 and 256 give the same result; 1 unit inlines more and is further away.

## Reproduce

    ./build.sh OUT            (prints the deps directory; cargo +1.95.0 --locked, needs the vendored crates)
    python3 compare.py OUT/release/deps
    python3 compare.py --check   (no build; rechecks the target digests in results.json)
