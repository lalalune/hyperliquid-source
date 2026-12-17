# RE-001 #3906 · JSON cursor panic and cleanup on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Non-UI, part-foundation-37. The single Rust unit in
`src/node115-json-error-position` uses std with no external Cargo dependencies.
The prior RE-014-node115-json-error-position implementation returned an owned
BeforeCursorFailure at cursor 2 on a one-byte input. That API remains available.
The new finish_or_panic continues this case into the diagnostic and dispatches
payload cleanup on unwind. The tests exercise both outcomes on that input.

## Observations

offline.log gives the disassembly and relocation targets. The verifier reads
the CIE encodings and FDE fields at the index coordinates from the ELF, decodes
227 instructions in five ranges (782 bytes) and checks local direct jump
destinations. These are bounded checks, not a complete CFG or new byte credit.

* The zero-line path from 2cf83a4 calls 1d77b20. At 1d77b36 the cursor in
  rdx and length in rsi reach 5c56920. Unsigned ja at 5c56931 excludes equality.
  The taken arm passes (0,cursor,length,location) to 16817e0 via 64df570.
  The location resolves to serde_json/src/read.rs line 422 column 69.
* Zero start takes jbe at 16817eb. Cursor above length takes ja at 168182b.
  At 168186d the stack argument pair preserves cursor then length. Both use
  1689420. The template at 445a7f contains two length-prefixed fragments
  and two c0 placeholders. The call at 16818a2 resolves to 1680e80.
* The LSDA call-site rows at 1c72b0 and 27898c cover the respective calls
  with action zero and nonzero landing pads. The inner pad 1d77b4e passes
  the saved record to 1daeb80 and resumes unwinding. The outer pad 2cf83ca
  passes the original pointer, 40 and zero to 635de30 and resumes.
* At 1daeb8b a **64-bit** zero first word selects the size at +16.
  Nonzero size reaches a tail release of the +8 pointer with flags zero.
  Otherwise a nonzero first word with **low 32 bits** equal to one enters
  the low-two-bit check of the +8 word. Subtracting two and comparing
  unsigned below two excludes 2 and 3. The following zero test excludes 0.
  Only 1 reaches base = word minus one and the indirect destructor path.

## Interpretation and limits

Existing catalogue names support Display, panic_fmt and sdallocx for 1689420,
1680e80 and 635de30. The probe compares panic payload text with the decoded
template and unsigned decimal arguments. It does not compare hook output or
source locations. The cleanup guard models the two landing pads under Rust
unwinding. Release and DropTagged are caller-supplied actions on opaque tokens.
Synthetic high bits test instruction widths without asserting valid enum values.
Native deallocation, vtable calls, nested failures, allocation failure, CPU
dispatch and binary identity remain outside this result. No captured code ran.
No new registration candidate or gate change.

## Offline replay from repository root

Use Linux AMD64, Python 3 with Capstone 5.0.7 and pyelftools 0.32, Rust 1.95.0.
The submitted commit identifies the tested tree. The verifier builds probe.rs
against the actual library in a temporary directory under work/. Four mutations
change the tag mask, unsigned branch or either LSDA pad after authentication.

```sh
p=research/work-items/RE-001-node115-part-foundation-37-proof
s=src/node115-json-error-position
make doctor
make verify
python3 "$p/verify.py" >work/37-replay.log
cmp "$p/offline.log" work/37-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --check "$s/lib.rs" "$p/probe.rs"
for mode in '' --release; do
  cargo +1.95.0 test -j2 --locked --offline --manifest-path "$s/Cargo.toml" $mode -- --test-threads=1
done
```

rust.log records seven passing tests per profile, including nine unwind cases,
a positioned bypass and an exact-end replacement. Test durations may vary.
