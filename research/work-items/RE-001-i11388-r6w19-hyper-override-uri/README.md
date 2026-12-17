# RE-001 / #11388 / #3929: Hyper override input and Rust control comparison

Component: network transport / private Hyper fork. Target: Linux x86-64 node
#115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662` from origin/main.
Re-fetched origin/main at `6668ecc362b0309e9f614cc91c16b83df7a8d340`; the
target, decoder tools and cited evidence paths are unchanged (validation.json).
Worker 19, remote checkout only.
Scope: static caller/data-flow inspection and independently authored Rust selector
object comparison. No captured execution, emulation, networking probes, shared
source changes, registry changes, or acceptance-gate request.

## New finding: the selector receives the displayed URI

The prior `RE-002-node115-deps-wave-override` packet explicitly left hostname
versus full URL unresolved. This packet resolves the immediate caller boundary:

| Enclosing FDE | Constructor call | URI formatter call | Formatted String passed in RSI |
| --- | --- | --- | --- |
| `0x159d600..0x159eab7` | `0x159dda5` | `0x159dd34` | `rsp+0x100` |
| `0x17457f0..0x17480df` | `0x1745f38` | `0x1745eb3` | `rsp+0x230` |
| `0x2a64e20..0x2a66324` | `0x2a655c5` | `0x2a65554` | `rsp+0xb0` |

All three constructor calls use RIP-indirect slot `0x64e1408`. Its ELF
R_X86_64_RELATIVE addend is `0x2e7c100`. The preceding formatter calls use slot
`0x64e1400`, whose addend is `0x2e4f8b0`. Each caller initializes an empty
String-shaped allocation triple, formats the URI at state offset `+0xc0` into
it, checks formatting success, moves the resulting triple, and passes its
address to the constructor. The constructor loads the input pointer and length
from this object's `+8` and `+16` at `0x2e7c186` / `0x2e7c18a`.

The formatter's complete 486-byte FDE contains separate scheme, authority,
path and query output branches. Its scheme template at `0x446fc7` is
`c0 03 3a 2f 2f 00` (`{}://`); its query template at `0x438eb0` is
`01 3f c0 00` (`?{}`). The path reads the string at object `+0x38/+0x40`,
uses the query split index at `+0x50`, and supplies `/` when appropriate.
This independently corroborates the URI formatter identification in
`RE-002-node115-tokio-format-raw`.

**Inference:** matching is against this displayed URI, including components
present in that URI, rather than a host-only string. This does not establish
that the URI still contains the original request's path/query: upstream caller
normalization and which URI forms reach these states remain untraced.

The three sites are the complete set found by scanning `.text` for direct
rel32 call/jump and RIP-indirect call/jump encodings to this function/slot,
then checking instruction boundaries in each enclosing FDE. Register-indirect
calls and address escapes are not exhaustively excluded. Of the four issue
connector addresses, `0x17457f0` is itself a constructor caller; the other three
are not in this enumerated set. A shared panic location does not make their
whole async functions interchangeable.

## Actual Rust control comparison

`selector.rs` is an MIT, independently expressed model of the already observed
loop. It uses `Option<BTreeMap<String, SocketAddr>>`, `String::contains`, a
previous-key reference, and the selected address. The comparison compiles this
source twice and inspects its actual machine instructions and relocations.
It does not substitute pseudo-code or tests of a Python model for Rust output.

| Predicate | Target branch | Rust object branch |
| --- | --- | --- |
| Disabled map skips selection | `0x2e7c145 -> 0x2e7cef6` | `+0x32 -> +0xbd5` |
| Empty pattern counts as a match | `0x2e7c3e7 -> 0x2e7ceb0` | `+0x1c1 -> +0x90` |
| Previous match triggers panic | `0x2e7ceb6 -> 0x2e7d3e7` | `+0x93 -> +0xbef` |
| Interior one-byte match is accepted | `0x2e7c414 -> 0x2e7ceb0` | `+0x1f3 -> +0x90` |
| Longer pattern skips the entry | `0x2e7c430 -> 0x2e7c1e0` | `+0x210 -> +0xcc` |

Both hit blocks test the previous key before copying the new 32-byte address.
Thus a second matching key triggers the panic regardless of address equality;
repeated occurrences of one key are not separate map entries. Both builds have
six calls to the SIMD substring helper. Actual compiler relocations identify
`bcmp` and the panic callback sequence (Option Debug, reference Display,
Option Debug). The compiler's compressed panic template is byte-identical to
target `0x44be0e`. The target's relocated Location resolves to
`z_forks/hyper-fork/src/client/connect/http.rs:494:21`. These corroborate the
previous selector packet; the caller-to-URI chain above is the new result.
The target also retains four direct calls to `0x2e7d9e0`, corroborating the
previous remote-constructor packet.

**Unmatched:** the target constructor FDE is 5,385 bytes; the standalone
selector is 3,334 bytes. The target includes remotes construction and cleanup
which the selector deliberately lacks. Traversal unrolling and register/stack
allocation also differ. No whole-body alignment, masking, raw-equality credit,
helper closure, ABI equivalence, or full private-fork rebuild is claimed.

## Reproduce

Run from repository root on Linux x86-64:

```sh
python3 -B research/work-items/RE-001-i11388-r6w19-hyper-override-uri/replay.py
(cd research/work-items/RE-001-i11388-r6w19-hyper-override-uri && sha256sum -c MANIFEST.sha256)
```

The default replay authenticates the ELF, decodes real `.eh_frame` ranges,
re-enumerates callers, rebuilds the Rust object twice, checks paired branch
witnesses and panic bytes, and compares all measurements/raw excerpts with the
committed files. It rejects three in-memory corruptions: inverted target and
compiler duplicate-match branches and an altered caller slot displacement.
The whole-file SHA check is separate from these instruction-level controls.
`--record` regenerates the two evidence JSON files; default replay writes only
transient objects under `work/r6w19/`.

Compiler: rustc 1.95.0 (`59807616e`, 2026-04-14), edition 2021, library object,
`-C opt-level=3 -C overflow-checks=yes -C lto=thin --emit=obj`. Thin LTO is
requested but there is no link step or whole-program optimization claim.
No Cargo dependencies or downloads. Two entire object outputs agree. Exact
commands, tool versions, body hashes, relocations, and ELF VA / object-offset
coordinates are in `measurements.json`; selected unmodified instructions are
in `raw.json`. No normalization masks. Python/Capstone/pyelftools parse data
only; neither the target nor the emitted probe is executed.

## Evidence and remaining work

Test results: `make doctor`, `make verify`, and `make reproduce` passed;
`validation.json` records log digests and concise output. Doctor reports
analysis ready, exact rebuild not ready, and Ghidra unavailable. The focused
replay and packet manifest checks pass. Coordinator owns final full suite and
catalogue validation; neither is claimed here.

Public-base reference: the existing Hyper tracing harness Cargo.lock pins
hyper 0.14.16, archive checksum
`b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55`.
No `hyper-0.14.16/src/client/connect/http.rs` or corresponding archive was found
in this assigned checkout, including ignored work files. Full patched-Hyper
comparison is blocked on provision of that licensed source and its dependencies
inside the authorized checkout; downloads and external caches were not used.
The standalone standard-library probe does not satisfy that full-build task.

Next: trace the URI's construction before state `+0xc0`, then integrate the
established selector and remote field into an authorized offline Hyper 0.14.16
source tree, compare the complete constructor and all four connector functions,
and retain data, helper, relocation and unwind differences. Issue #11388 and
#3929 full acceptance remain open. Prior packets and the prior branch are
unchanged.
