# RE-010 #3914 · Two argument formatters of the action-wire error Display

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The binary is only read, never executed.

**Question:** what source produces the two 54-byte functions `0x4228d60` and `0x4228de0`, which were on the
l1-shared part list by address proximity?

**Result:** both are `impl Display` bodies of the form `write!(f, "{}", *self.0)`. The first formats a
`String`, the second a `NonZeroU32`. Together with the two library formatters they reference, four complete
FDEs, 374 bytes, are equal to a Rust 1.95.0 ThinLTO build outside the relocation fields. All relocation
fields resolve to the expected places in #115. Three windows, 354 bytes, are newly registered. The
20-byte String formatter at `0x41d5360` is already registered as `node115-upper-twin-41d5360` (a
masked twin copy); this packet compares it again from a compiled build but does not register or credit it.
No acceptance gate changes.

| Window | Bytes | Owner | What it is |
| --- | ---: | --- | --- |
| `0x4228d60..0x4228d96` | 54 | action-wire | `write!(f, "{}", *self.0)` for a reference to `String` |
| `0x4228de0..0x4228e16` | 54 | action-wire | `write!(f, "{}", *self.0)` for a reference to `NonZeroU32` |
| `0x41d5360..0x41d5374` | 20 | foundation, dependency rust-alloc | `<String as Display>::fmt` |
| `0x4304280..0x4304376` | 246 | foundation, dependency rust-core | `<NonZero<u32> as Display>::fmt`, local instance |

# Observations

* Each of the two 54-byte functions has exactly one reference in `.text`: a RIP-relative `lea` at `0x46f2fc6`
  for `0x4228d60` and at `0x46f0b6e` for `0x4228de0`. Both lie inside the action-wire error Display FDE
  `0x46ef710`, 14,879 bytes, already registered as action-wire. No `.rela.dyn` entry points to them.
  verify.py checks both instructions.
* The pattern `sub rsp,0x18; mov rax,[rdi]; ... call [GOT fmt::write]` occurs exactly twice in `.text`
  according to the shape scan in offline.log.
* The second operand of `fmt::write` is the two-byte template `c0 00` at `0x43b857`, which is the template
  of a single `{}`.
* The u32 formatter is reached by `lea`, not through the GOT. The plain `u32` Display of core would be an
  external GOT load in this build; `NonZero<T>` Display is generic and is instantiated locally, so the
  reference is PC-relative. Its FDE length of 246 bytes and its body agree with that local instance.

# Inferences and unknowns

* The owner is action-wire because the only references are in its error Display. The source type names,
  `S` and `U` in the harness, are not known. Any newtype or variant field holding a reference to
  `String` or `NonZeroU32`, or a `Box`, with the same `write!` gives the same code; the harness does
  not claim a spelling.
* The two library formatters are upstream code and carry their dependency tags.
* The GOT slots, `fmt::write` at `0x64df6f0`, `Formatter::pad` at `0x64df720` and
  `Formatter::pad_integral` at `0x64dfa00`, are checked for consistency only; their contents are not
  identified here.

# Reproduce from the repository root

```sh
P=research/work-items/RE-010-node115-action-wire-display-thunks
python3 -B "$P/verify.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

verify.py builds `harness/` with `cargo +1.95.0 rustc --release --offline --locked`: opt-level 3, overflow
checks, 16 codegen units, ThinLTO, `-Csave-temps`, nothing linked. It extracts the four functions from the
post-LTO objects, compares them with `tools/byte_progress.compare`, resolves every relocation field in the
target and checks that body.bin and records.json equal the fresh build. `--write` regenerates both.
Toolchain: rustc 1.95.0 with LLVM 22.1.2, pyelftools 0.33, Python 3.12. The harness is MIT.
