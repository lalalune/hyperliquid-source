RE-010 · Pair clone handler, three router copies
================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: three complete FDEs of 421 B each match one rustc 1.95.0 rebuild
of `main.rs` **relocation-qualified**: 386/421 bytes per copy are
raw-equal and every difference lies in the nine declared relocation
fields (36 B). Three new windows (1,263 B; 1,158 B raw-equal) are
registered with the unplaced compiler body (`rebuilt.hex`) as source;
nothing from the target is written into it.

| Copy | Router call | Callee (decoded, not compared) |
| --- | --- | --- |
| 0x283b2e0..0x283b485 | 0x2bdc26b (direct 0x2bdbaa0) | 0x2bdd3b0 |
| 0x532e770..0x532e915 | 0x55fa167 (timed 0x55f99b0) | 0x54a4cb0 |
| 0x532e920..0x532eac5 | 0x55fb237 (timed 0x55faa80) | 0x54a45a0 |

Observed behavior (from the bytes): the handler clones its 0x50-byte
argument {16 B at +0, String at +0x10, String at +0x28, 16 B at +0x40}:
each String is copied with `_rjem_malloc` and `memcpy` through GOT slots
(GLOB_DAT `memcpy` name checked; dangling pointer 1 for length 0;
`alloc::raw_vec::handle_error` through a GOT slot on a null pointer). If
the second allocation fails, the landing pad frees the first copy with
`_rjem_sdallocx` (GOT slot, RELATIVE 0x635de30) and calls `_Unwind_Resume`
(0x63f0a50). The clone goes to the per-copy callee (`ex`, `user`, &clone).
An Ok niche 0x1a2 result carries a 20-byte value that becomes Success tag
2 with that value at +1; an error is copied (tag 0xf).

Source shape (inferences): a manual `Clone` that binds the two String
copies first (`let s1 = ...; let s2 = ...; Args { x, s1, s2, y }`); each
copy is `String::with_capacity(s.len())` plus `push_str`, as in the
name-spec packet. The callee result is matched into
`Ok(Success::A2(u))`. Negative control: building the struct literal with
the copies inline gives 32 non-relocation differences. The original is
probably `#[derive(Clone)]` with std `String::clone` inlined; that and all
names and field types are unknowns. The allocator is the inline
tikv-jemallocator 0.6.0 model. The LSDA and CFI bytes are not compared.

Replay
------

    python3 research/work-items/RE-010-node115-pair-clone-handlers/verify.py
    python3 research/work-items/RE-010-node115-pair-clone-handlers/verify.py --negative
    python3 -m unittest -v tests.test_action_dispatch_pair_clone_115
    cd research/work-items/RE-010-node115-pair-clone-handlers; sha256sum -c MANIFEST.sha256

`--write` regenerates records.json and rebuilt.hex. offline.log records the
commands and outputs. No gate change.

Change types: non-ui
