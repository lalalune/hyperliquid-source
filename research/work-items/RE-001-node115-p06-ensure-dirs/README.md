# RE-001 (#3906): base::fu copy_file (0x1505de0) matches once ensure_dirs binds the parent lookup first

- Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Component: foundation (base crate segment; base::fu file utilities). Static analysis and offline Rust builds
  only; no captured executable was run.
- New window: 0x1505de0..0x1505f8f (431 B), node115-p06-ensure-dirs-1505de0, compiled from source.

## Question

[RE-009-i3910-copy-file](../RE-009-i3910-copy-file/README.md) rebuilt copy_file with the same length and
instruction sequence as #115, but 27 bytes differed, all of them %rsp displacements. The rebuild could not share
the stack slot of the ensure_dirs local `dir` with the `Components` value of the inlined `Path::parent`, because
`dir` became live (MIR StorageLive) before the parent lookup ran. Thirty source variants did not change that.

## Result (observation)

ensure_dirs with the parent lookup in its own binding,

    pub fn ensure_dirs(path: &str) -> Result<()> {
        let parent = parent_dir(path);
        let dir = parent.unwrap_or(path);
        if !is_dir(dir) {
            std::fs::create_dir_all(dir).map_err(|e| anyhow!("ensure_dirs {dir}: {e}"))?;
        }
        Ok(())
    }

makes copy_file equal to #115 outside relocation fields: 431 B, 369 raw-equal, 0 differing bytes outside 16
relocation fields, all 16 referents equal (packet.py --check; 21 one-bit and 1 shift controls rejected).
The standalone ensure_dirs (0x15020f0, 210 B, already registered elsewhere) stays equal with this form
(controls.py line e-letparent). The inference is only that `dir` is first bound after the parent lookup;
`let parent = parent_dir(path);` is one source form that gives it, not proven to be the original spelling.

Controls (offline.log): the base form differs in 27 bytes (as before); shadowing with `let dir = dir;`, a
deferred `let dir; dir = ...` and an #[inline] mkdirs(dir) helper all stop the inlining of ensure_dirs into
copy_file (ensure_dirs 243 B, copy_file 231 B); binding `Path::new(path).parent()` first instead changes the
code (434 B). The earlier packet defined three of these variants in its controls.py but never ran them.

## Not matched here

- tmp_path 0x1502f90 (915 B, two inlined ensure_dirs) keeps the register permutation of its registered
  unmatched same-extent candidate (r13/rbp swapped); it is not changed or re-registered.
- write_bytes_to_file 0x15024a0 (561 B) and the empty-file writer 0x1505a50 (281 B) were probed in scratch
  builds: close but not equal (register choice in the writer; in 0x1505a50 #115 forwards a #[track_caller]
  location to the writer and does not tail-call it, which a same-module build does not). Not registered.

## Reproduce

    p=research/work-items/RE-001-node115-p06-ensure-dirs
    python3 -B $p/tools/packet.py $p --check                 (offline, no build)
    bash $p/build.sh work/ed                                 (builds the base::fu probe of RE-009-i3910-copy-file)
    python3 -B $p/tools/packet.py $p --rebuild --objects work/ed/objects
    python3 $p/controls.py work/edc base e-letparent         (about 4 minutes per variant)

build.sh runs the build.sh of the copy-file packet to assemble its workspace, applies ensure_dirs.patch.py and
builds again (Rust 1.95.0, the ThinLTO release profile of the probe). tools/ is the packet tool of
RE-001-node115-p06-l1map-insert-family. The tmp_path lines at the end of offline.log come from a scratch
diagnostic (instruction diff), kept as the negative result.
