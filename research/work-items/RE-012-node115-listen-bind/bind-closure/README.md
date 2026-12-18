# Listener bind closure: extent and relocation-qualified negative result

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `d51b3902a465249050e7f78e55ff8231f7a7be67`.
This is a diagnostic evidence packet for issue #3927. It does not change the
transport implementation or either native catalogue row. All target reads were
static; neither the target nor the rebuilt listener was executed.

## Observed native extents

`.eh_frame` gives these complete function extents in the authenticated ELF:

| Poll | FDE extent | Bytes | SHA-256 | Instructions | Blocks | Calls | Frame | LSDA sites |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| A | `0x2a64130..0x2a64bd7` | 2,727 | `47d0de50cc7f08adfa5cbdefe717183ed09312286acf00abe1a037d25cdfa161` | 544 | 112 | 53 | `0xf8` | 32 |
| B | `0x2b905a0..0x2b91042` | 2,722 | `1211adcc8256be7e443381a98b92f2078c58730332bcd2efc1837eddfe29939f` | 542 | 113 | 52 | `0xf8` | 31 |

Both bounded switch-table sequences have arities `4,4,5,4,4`. The full FDE
offsets, LSDA call sites/actions and compact hashes are in [results.json](results.json).
The comparator reads the FDE containing each requested start and rejects an
extent disagreement rather than inferring a body size from comments or seeds.

Native stores descriptor word `0xb`, converts the `NodePort` to the wildcard
address inside the poll, formats the owned exhausted-retry reason inline,
releases that reason and then calls `anyhow::Error::msg` at `0x2a02000`.
Socket construction is inline in both polls. These are observations about the
machine code, not proof of a particular Rust token sequence.

## Best diagnostic candidate and exact negative result

The ignored diagnostic combined four changes: generic `Into<SocketAddr>`
conversion at the start of the existing bind future, helper-free owned-reason
formatting with an explicit drop, a probe-local `From<NodePort>` conversion,
and `#[inline]` on Tokio's private `bind_addr`. Two locked/offline Rust 1.95.0
builds produced identical 2,727-byte `source-object.bin` bodies:

- object body SHA-256: `1c3bb0fe202ba39edb88dc82e249bb8427b4f7554423d505bf2fb541c5b3b2b1`
- linked body SHA-256: `38e31b5c8dcad3b4ebff721d4bb8d610d5c6da0fe4464359f8f8140e11c34f38`
- 542 instructions, 113 blocks, 52 calls, frame `0xe8`, 31 LSDA call sites
- switch arities `4,4,5,4,4`; 88 object relocations

This closes A's extent only. It is five bytes larger than B and is not a raw,
CFG, unwind or relocation-qualified match. Against A, [qualify_bind.py](qualify_bind.py)
uses the actual `Object.rela` tuples and reports:

| Measure | Result |
| --- | ---: |
| Raw equal bytes | 279 / 2,727 |
| Masked relocation bytes | 352 |
| Equal unmasked bytes | 217 / 2,375 |
| Unmasked differences | 2,158 |
| Relocation-qualified | **false** |

The controls rejected each of 2,375 single-byte mutations against an equal
baseline and confirmed that all 88 relocation fields are masked. Semantic
operand binding was not reached because unmasked bytes already reject the
candidate. Redirect fields are therefore not silently credited as evidence.

## Other bounded diagnostics

| Variant | Object bytes | Object SHA-256 |
| --- | ---: | --- |
| Original current source | 2,429 | `6acdee099ca8d71b5cb5f87d9868b3ed78eedd668eee42eca00e902319aeb9f9` |
| `#[inline]` Tokio `bind_addr` | 2,555 | `dc3af042eb4d7402be6d16958b1c11eb4fd184b6f8734dcea9bb1df872b32efe` |
| Inline Tokio plus always-inline `exhausted(&str)` | 2,709 | `448bfc8e95a7d8c3a070588ebc3add443fc39aa6d9491b5ccfdbeb2dd5000732` |
| Same, owned `String` | 2,747 | `541534bd7acc3ca66326ee9471376ba67d7d091a4b7a5bba09759e7cf3da175e` |
| Generic conversion, no word/drop changes | 2,714 | `eaf9700843ed65c5b3f035a4c6c77595e640241ab0eaf5a95eabaac949814975` |
| Diagnostic unused `descriptor_word: u64 = 11` | 2,734 | `f659eeee74660dd2469759ae060e43a89cff3325f08b3dbad44c00dc7a7093c2` |
| Word plus explicit reason drop | 2,747 | `69ef4a350c7b86692ccbbb5a9bdf89e01e0b0daa41318aaa4328f8f0e414bf33` |
| Separate async `listen(NodePort)` wrapper | 2,922 | `c4f50ad6489392b7d7cbfa4923130f051870fa3639645d61dde5cc25a5577736` |

The wrapper adds another coroutine state machine and is rejected as the caller
boundary. The unused word reproduces native `0xb` stores but has no established
field role; it is not promoted. A final `#[no_mangle]` Tokio diagnostic produced
2,719 linked bytes, SHA-256
`af102473807935fd8d745599b7644cd24a0621e036f9dcefa8150fe8026c2afe`,
541 instructions and frame `0xe8`; rustc warned that `#[inline]` is ignored on
an externally exported function. Forced attributes are experiments, not target
provenance.

## Regression checks and source decision

Both candidate build directories retained the three previously matched delay
polls with byte-identical unlinked and placed images: 955, 955 and 784 bytes.
Only diagnostic source line metadata changed. The saved delay placement proof
also passed independently.

The source itself was **not promoted**. The default copied net-utils test
configuration passed after correcting an ignored fixture symlink, but the
`async-tcp` configuration failed to compile: two existing `.into()` call sites
became type-ambiguous under `impl Into<SocketAddr>`, and the exhausted-text unit
test still referenced the removed helper. The remaining feature configurations
were not run after that failure. See [validation.txt](validation.txt).

## Inferred ownership and remaining unknowns

The conversion-in-poll and owned-reason drop order are useful source-shape
constraints. Inline socket construction under the diagnostic Tokio attribute is
consistent with native ownership of that code by these poll FDEs. None of this
establishes the original Tokio source, compiler graph or byte identity.

The remaining bounded question is which ordinary source/compiler boundary
accounts simultaneously for Tokio inlining, the native `0xb` descriptor field,
the four-byte future-layout difference and A/B landing-pad/context differences.
No partial-byte credit is claimed, both bind rows remain unmatched, and the full
node-runtime identity gate is unchanged.

## Reproduction

[reproduce.sh](reproduce.sh) creates a new shadow tree under ignored
`work/bind-closure-repro`, applies the [diagnostic inputs](candidate/) only there,
builds twice, and runs [inspect_bind.py](inspect_bind.py),
[compare_bind.py](compare_bind.py) and [qualify_bind.py](qualify_bind.py).
It refuses to overwrite an existing scratch directory and never runs a produced
binary. It requires Linux x86-64, cached crates, Rust 1.95.0/LLVM 22.1.2,
`objdump`, `readelf`, `nm` and Python `pyelftools`.
