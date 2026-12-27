# RE-010 #3924 · Token name check at 0x4308890

Component `action-dispatch`. Can safe Rust reproduce the whole name check that
[RE-010-node115-spot-token-spec](../RE-010-node115-spot-token-spec/README.md)
lists as its next comparison? The accepted names are already known:
[RE-010-node115-validator-l1-vote-behaviour](../RE-010-node115-validator-l1-vote-behaviour/README.md)
ran this function and added `token_name_valid` to `src/action-dispatch`, and it
records no byte window for the check. This packet adds the compiled comparison
and agrees with that rule. Static analysis only. The captured ELF is never executed.

| Property | Observation |
|---|---|
| Linux node #115 SHA-256 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Half-open range | `[0x4308890, 0x4308aaf)`, file offset `0x4307890`, 543 B |
| Unwind | FDE 76746 at `0xe98530`, CIE `0xca6ed8`, 17 matching CFA operations excluding padding, no LSDA |
| Comparison | 535/543 raw bytes equal, 535/535 outside relocation fields, `diffs=[]` |
| References | GOT slot `0x64e4e58`, 14 `call [rip+slot]` sites, no direct call or jump |

## Rule

The name must be one to six bytes. Every character must be `A-Z`, except that
the last may also be `0-9` when the name is longer than one byte. So `A`, `USDC`
and `BTC2` pass, and `1`, `A1B`, `usdc`, the empty name and seven letters fail.

- `0x4308898..0x43088a4` rejects length outside 1..=6 with tag 0xfb.
- `0x43088b4` splits on length 1. The one-byte loop at `0x43089d0` tests only
  `ch - 0x41 < 0x1a`.
- In the longer loop `0x4308970..0x43089a5` compares the saturated position
  plus one with the byte length. Only an equal position reaches the digit
  test `ch - 0x30 < 10`.
- Success stores 0x1a2 at the result, the tag the callers compare.

The position counts characters and the length counts bytes. Any multibyte
character is rejected by the letter and digit tests, so this has no effect
on accepted names.

## Operands

| Field | RELA type | Verified reference |
|---|---|---|
| 0x215 | PC32 | `0x6483978`, `Location` for `core/src/iter/adapters/enumerate.rs:120:17`, equal to the object's |
| 0x21b | GOTPCREL | `0x64df520`, R_X86_64_RELATIVE to `0x1681da0`, whose text is `attempt to add with overflow` |

The location identifies `chars().enumerate()` with overflow checks enabled.

## Inference and limits

Names and the error enum are inferred. Its size and alignment follow the
spot-token-spec packet and only tags 0xfb and 0x1a2 are observed here.

**The source has a code generation constraint that is not claimed as original
source.** An unreachable `name.len() > 6` arm selects a plain increment instead
of the saturating one. The behavior is the same without it. With only
`index.saturating_add(1)` the function has the same 543-byte extent and CFA but
528/535 bytes match, differing at 0xe0-0xe2, 0xe4-0xe5 and 0x116-0x117. There
the compiler computes the increment twice, while the node shares one. The
original spelling that produces the shared increment remains unknown.

No caller, helper body, linked-image or whole-node equivalence is claimed.
No catalogue registration or gate change. Next, find
a source spelling that shares the increment without the constraint.

## Replay

From this directory with Rust 1.95.0 and GNU readelf. Live checks need
`HL_NODE_115_BIN` set to the pinned ELF, or the repository artifact.

```sh
sha256sum -c MANIFEST.sha256
(cd harness && cargo test --offline --locked -j 1)
python3 -B verify.py --live --rebuild --controls
python3 -B verify.py --offline --rebuild --controls
```

The crate forbids unsafe code and has no dependencies or LLVM arguments.
Release uses optimization level 3, overflow checks and one codegen unit. The
2,233 controls run with body digests disabled, so each must fail a structural
check. They flip bit 0 and bit 7 of every target and object byte, one at a
time, and also change extents, relocations, CFA operations, the panic
location, the GOT and the LSDA flag. Offline mode replays recorded
displacements and checks the pinned target digest. Only live mode checks the
ELF, GOT, call census and target unwind data. Set `HL_TOKEN_NAME_OFFLINE=1` to
force offline mode in the Python tests.
