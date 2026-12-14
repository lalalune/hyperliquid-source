# RE-012 | Recover attached suffix handling for the seven node #115 writer switches

Component node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `dddf1758cb918c3bdbd05fb854217fa69ada01d7`. Addresses are linked ELF virtual
addresses before load bias. All analysis is offline.

## Is the text after an equals sign interpreted as a boolean?

The [common declarations](../../RE-012-node115-cli-common-settings/README.md)
separate seven writer switches from the clearinghouse value option. The
runtime recorded `--write-trades=false` as present while the executable
rejected the token outright. This follows the long-name split through the
writer occurrence call, a step between those declarations and the
[output settings reader](../../RE-012-startup-output-settings-115/README.md).

## Direct observations

* Six consecutive registrations, and the one following the 0x424
  clearinghouse declaration, have flag words 0x404. The registration
  branch at 0x1638d2d uses mask 0x20. See the existing
  [lowering analysis](../../RE-012-node115-cli-option-registration/README.md)
  for record ownership and layout.
* On finding 0x3d at 0x16318c5, the parser strips leading hyphens.
  At 0x1631b16 it splits on the first equals sign. R14:R15 is the
  name pointer and prefix length. The suffix pointer and length go to
  stack offsets +0x40 and +0x50. The 0x1e8-stride option path reloads
  both at 0x1631c6e and 0x1631c88 and calls 0x163a070.
* The flag path instead overwrites +0x48 with the end of the 0xf0-stride
  table. It compares the prefix with +0xc8/+0xd0. On a direct hit the
  help/version check at 0x1631e19 sees only the prefix. No writer has
  the special four- or seven-byte name. At 0x1631e47, RDX points to
  the flag record and RCX to the matcher. The callee takes the internal
  name from +0x78/+0x80, calls 0x1667540 and passes the current index
  to 0x1667010. It receives neither suffix pointer nor length.
  The returned success sentinel reaches the ordinary flag continuation.

## Reconstruction

For these seven long names an attached suffix still sets the writer.
In particular, `=false` **enables** the writer. Omit a switch to leave it
disabled. Restrict this rule to already declared writer flags. An unknown
writer, a separate positional word and a value attached to the local
dry-run extension still fail. A clearinghouse value of `false` remains
the five bytes of its argument. The tests compare the two reconstructed
settings readers over seven writers, both modes and four suffix forms.

No conclusion about the EVM RPC alias, short options, option repetition,
arbitrary UTF-8 or every possible parser setting. The two RPC spellings
have separate existing regression tests. A follow-up can trace the
alias-specific comparison and occurrence validation independently.

## Replay

From the repository root with the pinned LFS object and GNU binutils on PATH.
The [target transcript](target.log) retains the selected instructions and bytes,
the containing unwind ranges and relocation destinations. Tool versions affect
disassembly formatting. No machine-code similarity metric or masking is used.

```sh
mkdir -p work
python3 -B research/work-items/RE-012-startup-output-settings-115/writer-switch-suffix/replay.py > work/writers-target.log
diff -u research/work-items/RE-012-startup-output-settings-115/writer-switch-suffix/target.log work/writers-target.log
cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked --test writer_switch_suffix
```

Python 3.14.7 / GNU objdump (GNU Binutils) 2.47.20260726 / rustc 1.95.0 (59807616e 2026-04-14). No captured program was executed.
No component gate changes or whole-parser or whole-node equivalence claims.

[Focused output](tests.log) includes the base failure and the passing run.
To repeat the failure, copy only `src/hl-node/tests/writer_switch_suffix.rs`
onto the base above and rerun the same Cargo command with the locked dependencies
cached. These tests run reconstructed Rust only. They do not establish binary
equivalence or exact error text.
