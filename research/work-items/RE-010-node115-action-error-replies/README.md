# RE-010 #3924: Which reply text does a rejected #115 action produce?

- Component ID: `action-dispatch` (issue #3924, task RE-010), response/error
  serialization step of the SetReferrer trace.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: investigation base
  `c11e06ce6e7d960305f5fbcb99dfb28c61a6df70`. No reference source was used.
- Claim status: observations are the FDE bodies, jump tables, code table,
  relocations, templates and caller instructions that `verify.py` re-reads.
  Inferences are marked below. The callers' flag meaning, the reason for the
  `StaticConfig` force and the remaining success arms are unresolved.
- Scope included: the three error reply converter copies, the public-code
  function `0x46f3210` and its table, the forced `LazyLock<StaticConfig>`,
  the six direct callers of the first copy and the 15-arm success converter
  `0x36aec00` as an arm map. Scope excluded: the vector callees `0x3d72170`
  and `0x3d72990` (success tags 0 and 1), the TWAP order nested result
  (tag 4), unnamed success tags 3, 6, 8, 9, 12 and 13, the API JSON encoding
  of a reply, and the callers at `0x2d2fa80` and `0x2d301b0`.

[RE-010-node115-router-callers](../RE-010-node115-router-callers/README.md)
left the two reply conversions of the stream caller as hooks ("actual reply
formatting" open). [action-wire-error-display-115](../action-wire-error-display-115/README.md)
recovered the Display text of all 418 error tags. This packet joins them: it
recovers which text a returned error becomes and shows that the router's
callers do not always use the Display text.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0 (59807616e 2026-04-14). The verifier reads the ELF as data,
reuses `tools/elf_index.py`, `tools/fde_extents.py` and the template grammar
and Display model of `tools/action_wire_error_display_115.py`, and runs in
about 5 s. It never executes or emulates target code.

```sh
p=research/work-items/RE-010-node115-action-error-replies
python3 -B "$p/verify.py" > work/error-replies.log && cmp work/error-replies.log "$p/verify.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path src/action-dispatch/Cargo.toml
CARGO_TARGET_DIR=work/target/action-dispatch cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test replies
CARGO_TARGET_DIR=work/target/action-dispatch cargo +1.95.0 clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
```

`verify.py --write` regenerates `classes.tsv` and `success-arms.tsv`. The
default mode requires both files to equal the derived tables and then
requires all 16 corruption controls to fail semantic validation with the
digest gate bypassed.

## Evidence

All addresses are linked ELF virtual addresses; ranges are half-open.

### Three copies of one converter

| Copy | FDE | Jump table | String `fmt::Write` vtable | Panic location |
| --- | --- | --- | --- | --- |
| 1 | `0x25f77a0..0x25f79ea` | `0x5f0510` | `0x6433078` | `0x64330a8` |
| 2 | `0x46de430..0x46de67a` | `0x7d7b94` | `0x6493700` | `0x6493730` |
| 3 | `0x4e4c690..0x4e4c8da` | `0x9179b8` | `0x649daa0` | `0x649dad0` |

Each copy is 586 bytes and 129 instructions. After masking RIP
displacements and rel32 branch operands, the three bodies are byte-equal.
Every resolved target is equal except the five per-copy data items above
plus the panic message (`0x5f218f`, `0x7db90e`, `0x9187cf`) and the
`fmt::Error` Debug vtable. Each message is the 55 bytes `a Display
implementation returned an error unexpectedly`. Each location is
`/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/string.rs:2916:14`,
the rustc 1.95.0 sysroot. These are codegen-unit duplicates. The bodies
of their per-copy `String` write methods are not compared here.

The entry saves `edx` in `ebp` (+0x0c), loads the `u16` tag at the error's
+0 (+0x14) and jumps through 418 signed rel32 words without a range check.
Every word selects one of three arms, and all three tables select the same
arm for every tag:

| Arm | Tags | Instructions |
| --- | ---: | --- |
| `+0x27` display | 183 | `String::new()`, formatter options `0x60000020`, `call [0x64e28a0]` (RELATIVE `0x46ef710`, the action error Display body), `jne` to the `unwrap_failed` panic, store |
| `+0x9a` display_flagged | 168 | as above, then `test bpl, bpl; je store`, then `mov rdi, [0x64e0918]; mov eax, [rdi+0x50]; test eax, eax; je store; jmp force` |
| `+0x120` masked | 67 | `call [0x64e5fa8]` (`0x46f3210`), `format_inner` (`0x141e3a0`) on template `0x449bd4` with `<u32 as Display>::fmt` (`0x1688a20`), then the same `LazyLock` test without a flag test |

The store at `+0x177` writes the 24-byte `String` to `rdi`. The force at
`+0x1e0` calls `std` futex `Once::call` (`0x5c87d50`) on `0x64f06c0+0x50`
with `ignore_poisoning = 1`, closure vtable `0x6411220` (call_once shim
`0x1774c80`, call_mut `0x1774bf0`) and location
`library/std/src/sync/once.rs:219:20`, and then returns to the store. No
instruction reads the lazily created value. The `.data` word at `0x64f06c0`
carries a RELATIVE relocation to `0x17785f0`, and the `Once` state at
`0x64f0710` starts as 3 (INCOMPLETE; COMPLETE is 0). Other packets register
`0x17785f0` as `StaticConfig::new` and `0x1774c80`/`0x1774bf0` as the
`LazyLock<StaticConfig>` shims in `research/byte-windows.json`. The
verifier checks those labels in the index and in the shard files it lists. The RE-015 harness in
`RE-015-i3909-cgu-reloc-placements` reconstructs that initializer as a
home-directory lookup that selects `~/cham` or `~/hl` and may create
`~/hl`. This packet does not re-derive that body.

Template `0x449bd4` is `17 "Unexpected error (code=" c0 01 ")" 00`: a
23-byte literal, one argument and a one-byte literal in the grammar of
`0x1680500`.

### Public codes

`0x46f3210..0x46f321e` is `movzx eax, word [rdi]; lea rcx, [0x7de728];
mov eax, [rcx+rax*4]; ret`. Its only callers are the masked arms of the
three copies, through slot `0x64e5fa8`. The 418 `u32` codes are distinct and
span `0..=548`, leaving 131 unused values below the maximum. They are not
the tag: tag 2 has code 237, tag 3 has code 2. Inference: the codes are
stable public identifiers that survive variant removal. Tag `0x81`
(`Action not allowed`) is therefore answered with `Unexpected error
(code=356)`, and tag `0x21` with `Unexpected error (code=32)`.

### Callers of copy 1

| Call site | Function | `edx` | After the call |
| --- | --- | --- | --- |
| `0x2704d7b` | `0x27048a0` stream router caller | `movzx edx, byte [rsp+0xe]` (row +0x124) | `String` at reply +8, tag `0xf` at `[rsp+0x78]`, drop `0x2df6730` |
| `0x270551e` | `0x2705280` keyed-result loop | `movzx edx, al` | tag `0xf` at `[rsp+0x168]`, drop |
| `0x2c710fc` | `0x2c70fe0`, parent of the wrapped caller | `xor edx, edx` | tag `0xf` at `[rsp+0x28]`, drop |
| `0x2c71a8d` | `0x2c71250` end-block processing | `xor edx, edx` | tag `0xf` at `[rsp+0x110]`, drop |
| `0x2d2fd15` | `0x2d2fa80` | `xor edx, edx` | no tag store in the next nine instructions |
| `0x2d30443` | `0x2d301b0` | `xor edx, edx` | no tag store in the next nine instructions |

These six are every rel32 call to `0x25f77a0` in `.text`. The same scan,
kept only where a linear sweep of the containing FDE decodes the call, finds
27 calls to copy 2 in 22 functions (the success converter among them) and
12 calls to copy 3 in 12 functions. Only the first two rows above can pass a
nonzero flag. The flag's meaning is not established here.

### Success converter `0x36aec00..0x36aef61`

It loads the reply tag byte, jumps through 15 rel32 words at `0x799db0` and
stores the tag back at `+0x31f`. The next word, `0x799dec`, already starts the
table of the following function (`lea` at `0x36aef86`), so tag 15 has no arm;
read against `0x799db0` it gives `0x36aef5a`, the last byte of the `call` at
`0x36aef56`. `success-arms.tsv` lists the arms. Tag 14
(`+0x31f`) writes only the tag. Tags 2 and 7 copy 20 bytes from +1. Tag 10
copies one byte from +1 and tag 11 copies 32 bytes. Tags 4 and 5 test the
nested word at +0x10 against `0x1a2`. Success stores `0x8000000000000000` at
reply +8, the `String` capacity niche. Otherwise the nested error at +0x10
goes to copy 2 with the same flag byte (`movzx edx, dl`) and is dropped by
`0x3d57b80`. Tag 13 converts a chrono-style date, seconds and nanoseconds
into Unix milliseconds clamped at zero. Tags 0 and 1 map vectors of
0x70-byte rows through `0x3d72170` and `0x3d72990`.

## Implementation and comparison

`src/action-dispatch/src/reply.rs` (MIT, independently written) holds the
418 classes and public codes as data and implements:

- `error_reply(tag, flag, display)` follows the three arms. A masked tag never
  calls `display`. Only a nonzero flag byte forces the lazy value on
  the flagged arm. A tag above 417 has no reply.
- `static_error_reply` covers `DispatchError::Rejected` tags whose Display
  text has no arguments, using the action-wire message table.
- `SuccessReply::from_result` projects the six modelled `HandlerResult`
  variants to their established arms. Order and TWAP order results return
  None. Update: [RE-010-node115-order-cancel-replies](../RE-010-node115-order-cancel-replies/README.md)
  added the order arm, so `OrderRejected` now returns an order reply with one
  error item. `MANIFEST.sha256` pins the extended Rust files, whose tests
  still check this packet's error reply claims.
  [RE-010-node115-order-status-writers](../RE-010-node115-order-status-writers/README.md)
  later added `OrderStatus` and the `HandlerResult::Orders` arm; the manifest
  pins that version.

`tests/replies.rs` checks all 418 rows of `classes.tsv`: class, code, text
equality with the action-wire message table, and the converted text. It
also covers flag bytes 0, 1, 0x80 and 0xff, masked templates, missing
renderers and out-of-table tags. It checks the six success arms against
`success-arms.tsv`. Its SetReferrer test routes detached actions through
`CallerState::append`, the prior-key checks, shared admission and the
logical referral writers into stream receipts:

| Outcome | Native word | Reply |
| --- | --- | --- |
| self-referral | `0xa2` | `Cannot self-refer`, no force |
| missing code (case-sensitive) | `0xa6` | `Referral code not registered`, no force |
| quota exhausted | `0xa5` | `Referral code has no more referrals left until next referral refresh.`, no force |
| code of 101 bytes | `0x158` | `Invalid input length`, force iff row byte +0x124 is nonzero |
| assigned | `0x1a2` | success tag 14, no payload |
| already set | `0xa3` | `Referrer already set`, no force |
| restricted alias | `0x120` | `Can only send reduce-only orders.`, force with flag 1 |
| expired row | `0xd0` | `Action already expired`, router not called |

The length check precedes the writer, so a 101-byte code returns `0x158`
even after the referrer is set. No byte comparison of compiled Rust is
claimed. The tables are data transcribed by the verifier. They are not
code. No byte-window registration is proposed.

## Results and limitations

Change types: non-ui

Test results: on base `c11e06ce6` with this change, `verify.py` passed
with 53 instruction anchors, 6 callers and 16 of 16 controls rejected
(`verify.log`). The full `action-dispatch` debug suite passed 254 tests in
26 binaries, 4 of them in `replies`. Release builds of `replies`, `callers`
and `handler_admission` passed 114 tests. Clippy `--all-targets -D
warnings` and rustfmt on both new files passed. The crate's existing
rustfmt drift in `admission.rs` and `lib.rs` was left unchanged.

Proof of change: before this packet the router callers' conversion was an
opaque hook and the 67 masked tags would have been reported with their
Display text. The masked control (`copy 1 unmasks tag 0x81`) and the
per-copy table controls fail validation.

Runtime logs: `verify.log` is the complete offline output. The node and
visor were not executed. No network, keys or chain actions were used.

- Counts: 418 tags = 183 display + 168 display_flagged + 67 masked, equal in
  3 of 3 copies. 15 success arms: 6 projected in Rust, 9 recorded only.
- Unknown: why the flagged and masked arms force `StaticConfig` without
  reading it (inference: a compiled-out log statement); the flag's origin;
  callers `0x2d2fa80` and `0x2d301b0`; the bodies of the per-copy write
  methods; the API encoding of replies; success tags 0, 1, 3, 4, 6, 8, 9, 12
  and 13.
- No progress gate is requested. The SetReferrer trace now has a target-bound
  reply step. Its writer callees' physical map ABI, payload decoder and
  signature recovery remain separate.

Next question: what do `0x3d72170` and `0x3d72990` write for each 0x70-byte
order or cancel status? That closes success tags 0 and 1 and the
`OrderRejected` reply.
