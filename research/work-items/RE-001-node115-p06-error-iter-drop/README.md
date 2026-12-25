# RE-001 node 115: vec::IntoIter<Option<Error>> drop at 0x3d62d60 (part foundation-p06)

Issue #3906. Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The complete `.eh_frame` FDE `0x3d62d60` (225 bytes) equals the compiled
`<alloc::vec::into_iter::IntoIter<Option<Error>> as Drop>::drop` outside its 6 relocation fields (201 bytes raw-equal).
Four fields resolve to the same destination as in the build (`_rjem_sdallocx` twice, `_Unwind_Resume`,
`panic_in_cleanup`). The two calls to `0x3d57b80` resolve only to the registered window `node115-xcopy-3d57b80`
(an exact copy of the shared Error drop `0x42320d0`); the Error drop compiled here differs from it in 5 bytes, so that
destination is not shown by compilation. `Error` is the 418-variant, 112-byte model of
`RE-001-i3925-vaults-error-drop` (`src/tags.rs` copied unchanged). Tagged `component: foundation, dependency: rust-alloc`,
like the other `IntoIter::drop` windows.

## Observations (from the node bytes)

- Elements are 0x70 bytes; an element whose u16 tag is 0x1a2 is skipped, every other one is passed to `0x3d57b80`.
  0x1a2 = 418 is the first value after the 418 Error variants, i.e. the niche of `Option<Error>` (or `Result<(), Error>`).
- The buffer is freed with `cap * 0x70` bytes; the landing pad finishes the remaining elements and frees the buffer.
- Callers: 0x3d3a4a3, 0x3d3a4e1, 0x3d722ca, 0x3d7230d, 0x3d72335, 0x3d72a76 (none registered).

## Inferences and unknowns

- `Option<Error>` and `Result<(), Error>` give the same body; which one the node uses is not known.
- The crate compiles both instances. With only the `Option` instance (and with the `error_drop` reference removed) the
  drop is 188 bytes instead of 225 (two scratch builds, not logged).

## Reproduce

    p=research/work-items/RE-001-node115-p06-error-iter-drop
    bash $p/build.sh SCRATCH
    python3 -B $p/tools/packet.py $p --rebuild --objects SCRATCH/objects
    python3 -B $p/tools/packet.py $p --check

`build.sh` runs Cargo offline (`Cargo.toml` and `Cargo.lock` from `RE-001-i3925-vaults-error-drop`, renamed) and splits the
archive into this crate and the other members. `tools/` is copied unchanged from `RE-001-node115-p08-rayon-job-drop`.
`offline.log` holds the commands and outputs, including the `--write` that registered the window in
`research/byte-windows/p06-error-iter-drop.json`.
