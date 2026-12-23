# RE-001 (#3906): base::fu zip_inner (0x1505f90) matches once the Shell is moved into an inlined runner

- Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Component: foundation (base crate segment; base::fu file utilities). Static analysis and offline Rust builds
  only; no captured executable was run.
- New window: 0x1505f90..0x1506405 (1142 B), node115-p06-zip-inner-1505f90, compiled from source.

## What the function does (observation, from #115 bytes and strings)

zip_inner(src, args) returns the error `zip_inner: SRC` when src already ends in `.lz4`, builds dst =
`SRC.lz4`, removes dst if it exists (remove_file_if_exists), quotes src and dst with shlex::try_quote
(errors `zip_inner SRC: E` and `zip_inner DST: E`), formats `lz4 -q -9 RM SRC DST` with RM = `--rm` when
the original is to be removed, sets the shell output mode to Discard when silent (else Capture), runs the
command through the shared runner 0x1535fd0 (called with a pointer to the Shell), drops the Shell and
returns dst. Its single caller is first-party (owners.tsv: lead, component:foundation).

## Result

The source is fu_zip_inner.rs (appended to base/src/fu.rs by zip_inner.patch.py; Shell declares `output`
before `cmd`). The function body is the straightforward one above, ending in

    run_owned(shell)?;
    Ok(dst)

with

    #[inline]
    pub fn run_owned(shell: crate::shell::Shell) -> Result<()> {
        let r = n115_1535fd0(&shell);
        drop(shell);
        r
    }

Observation (packet.py --check, offline.log): 1142 B, 1014 raw-equal, 0 bytes differ outside 34 relocation
fields; 31 referents equal, 2 go to the registered shlex quote window at 0x5c67050, and 1 is the stand-in
n115_1535fd0, whose destination in #115 is 0x1535fd0 (not registered; it is on the foundation-p01 list).
59 one-bit and 1 shift controls are rejected.

## Why the runner helper (inference)

With the Shell borrowed in zip_inner itself (`let r = n115_1535fd0(&shell); drop(shell); r?;`) the
build has the 238 instructions of #115, but other %rsp displacements (1160 B in this workspace). A scratch dump of the frame objects
before and after LLVM stack colouring (-print-before/-print-after=stack-coloring) showed why: the Shell
slot (32 B, 16-aligned) carried lifetime markers and absorbed a 16-byte temporary of the early
`zip_inner: SRC` error. #115 places that temporary in another 24-byte slot and the next one in the
quoted-src slot, which is what happens when the Shell slot is not a colouring candidate. The changed use
counts then also change the X86 frame-object order. Moving the Shell by value into a small inlined
function removes its storage markers once MIR inlining merges the argument with the caller local. The
helper is one source form with that effect. Its name, and whether it is a Shell method such as a
`run(self)`, are not known.

Controls (controls.py, offline.log; bytes counted outside the relocation fields of the compiled object):
`borrow` (the form above without the helper) gives 1160 B with 738 differing bytes, `borrow-block` (Shell
inside a block) the same, `borrow-letcmd` (command string in its own binding) 1130 B with 871; all three
keep the 238 instructions of #115. `helper-no-inline-attr` (the helper without #[inline]) is equal like
the packet form, so the attribute is not needed in this probe. The stack-colouring dump itself is a
scratch diagnostic (an LLVM print option on a larger probe workspace) and is not part of this packet; the
controls are what the packet shows.

## Not matched here

- 0x1535fd0, the shell runner, is a stand-in; this packet does not register it.
- copy_dir_with_options 0x15028f0 (648 B) builds the same Shell type; its frame difference (0xc8 against
  0xd8) is not retested in this packet.

## Reproduce

    p=research/work-items/RE-001-node115-p06-zip-inner
    python3 -B $p/tools/packet.py $p --check                 (offline, no build)
    bash $p/build.sh work/zb                                 (ensure-dirs probe workspace + zip_inner.patch.py)
    python3 -B $p/tools/packet.py $p --rebuild --objects work/zb/objects
    python3 $p/controls.py work/zb                           (about 2 minutes per variant)

tools/ is the packet tool of RE-001-node115-p06-ensure-dirs with one fix: the stand-in name is read up to
the `17h<hash>E` suffix of the mangled symbol (before, `n115_1535fd017` was parsed as the address).
