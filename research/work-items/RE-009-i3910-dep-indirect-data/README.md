# RE-009 #3910 · Storage error table and bytecode diagnostics

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The target and compiled probes
were parsed statically. Neither was executed.

The [parent packet](../RE-009-i3910-dep-relro/README.md) placed two
88-byte Error tables and the addends of a three-pointer decoder vector.
The five referenced objects here occupy 156 bytes. **Four disjoint
records add 124 raw-equal bytes** of Storage's vendored dependencies,
including 108 bytes outside two eight-byte pointer slots. There is no new
instruction or first-party credit. The existing Storage identity gate
remains open.

| Start | Exclusive end | Bytes | Role | Proposed bytes |
| --- | --- | ---: | --- | ---: |
| 0x63f99a0 | 0x63f99c0 | 32 | Display supertrait for shlex QuoteError | 0 |
| 0x63f9f40 | 0x63f9f60 | 32 | Display supertrait for anyhow ErrorImpl with QuoteError | 32 |
| 0x941d03 | 0x941d1f | 28 | Eip7702DecodeError InvalidLength | 28 |
| 0x941d1f | 0x941d43 | 36 | Eip7702DecodeError InvalidMagic | 36 |
| 0x941d43 | 0x941d5f | 28 | Eip7702DecodeError UnsupportedVersion | 28 |

The working snapshot at `ff4f64cdc1` lacked the borrowed table. Upstream
`d006327f3146` already carries it as `elf-data-core-dec24-w1-section-63f99a0`,
with the same +24 addend. It remains a checked witness. [data.bin](data.bin)
contains only the remaining four compiler outputs in the order above.
The proposed intervals had no intersections with either the staged tree
or upstream `c8c25d940042c55e2b927d4a41ea8dd712e6637e`.

## Independent compiler inputs

[build.sh](build.sh) uses rustc 1.95.0, ThinLTO, 16 codegen units and
overflow checks. [probe.rs](probe.rs) retains the vendored
[shlex 1.3.0](../../../src/node115-db/vendor/shlex-1.3.0/) QuoteError
constructor in [anyhow 1.0.86](../../../src/node115-base/vendor/anyhow-1.0.86/).
Using a single error type emits a named
`drop_in_place<anyhow::error::ErrorImpl<shlex::QuoteError>>`. The earlier
multi-type object shared the destructor with a formatting error.
The selected build uses the repository's
[jem_abi](../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs)
allocator shim, which ultimately calls libc. With the default allocator
the LazyLock drop has 554 bytes. With the shim all 268 non-field bytes
of its 316-byte body match. This tests a compiler ABI assumption only.

For the diagnostics, the same probe builds the enum, Display and Error
implementations directly from the vendored MIT
[revm-bytecode 41.0.0 source](../../../src/node115-db/vendor/revm-bytecode-41.0.0/src/eip7702.rs).
The source slice excludes independent hash and magic constants.
[capture.py](capture.py) has no node input. It traverses post-ThinLTO
ELF sections, checks the methods in the linked image, follows the three
PC32 entries of the probe's relative switch and extracts the entire
literal sections. The [rmp-serde probe](../RE-009-i3910-account-link/)
independently emits the same lengths and messages using absolute pointer
slots. The new formatter uses a different table encoding from the node's
custom error conversion. No formatter or pointer-vector code is claimed.

## Redaction and placement

[predict.py](predict.py) fills both 120-byte Display and Error pairs, both
24-byte diagnostic pointer vectors and all 92 message bytes with 0x55,
then 0xcc. All 26 associated ELF64 relocation entries and their parsed
values are withheld too. Both runs produce identical predictions. The
prior Error placement used its adjacent Display tables, so its observed
method addends supply no input here.

* The complete 152-byte constructor at `0x14cbe80` has the expected object
  template and selects the six-entry table at `0x63fa258`. Slots +8 and
  +16 lead to the 12-byte borrowed and 11-byte boxed accessors at
  `0x14cb630` and `0x14cb970`. Their lea operands identify the starts of
  the hidden Error tables. The linked input places the Display object
  immediately before each Error object and references it at +40.
* Fourteen consecutive disjoint boxed peers use `0x14cd390` as Display,
  one of eight full 23-byte body matches. The two peer Error tables at
  `0x63f9ab0` and `0x63f9d08` share the selected payload layout of size
  56 and alignment 8. Both select `0x14c5370` for the drop, distinguishing
  it from ten other matching templates. This inference assumes that the
  linker preserved the observed adjacent layout and method sharing.
* The drop tests the word at +8 against 2 and, on equality, tail-calls
  `0x1553950` on the payload at +16. The constructor also calls that
  LazyLock drop. The boxed Display code calls through the error's +8
  accessor and dispatches through +32 in its returned trait table.
  For this QuoteError instance, the unique reference to the 45-byte
  shlex message at `0x947209` selects `0x5c66f50` among 20 formatter
  templates. Its final formatter callback comes from runtime slot +24.
  The receiver and ultimate callback address remain unknown.
* The registered [JumpTable formatter](../RE-002-node115-tokio-revm-jump-table/)
  at `0x5bde720` references the adjacent names `JumpTable` and `map`
  with immediate lengths 9 and 3. The [Bytecode Arc cleanup](../RE-002-node115-tokio-revm-bytecode-arc/)
  at `0x5bde820` independently references the following Once diagnostic
  twice. The three compiler messages fill the intervening 92 bytes.
  The custom conversion at `0x3046600` selects tables `0x797980` and
  `0x6464fd8`. Sites in `0x2a07040` and `0x2a098b0` select another
  pair at `0x602e58` and `0x6445a70`. Both pointer vectors resolve in
  the inferred enum order. The two larger functions supply instruction
  witnesses only.

All three methods directly referenced by the Display tables and the
LazyLock target are already registered. Their original ownership and
remaining operand gaps are unchanged. The extra checked pointers, method
templates and decoder vectors receive no additional registration.

## Reproduction

[INPUTS.sha256](INPUTS.sha256) pins the source and previous compiler inputs.
[compiler.json](compiler.json) is the common result of two independent
Linux builds. [records.json](records.json) includes the instruction
evidence, peer set, candidate counts, per-body raw and normalized
comparisons and 14 complete ELF64 RELA checks. [offline.log](offline.log)
records the non-UI build, rejection controls and isolated registry run.
The controls flip a bit at each of 156 object and 336 relocation byte
positions. They also exchange equal-length diagnostics, substitute a
different same-shape peer destructor and remove the boxed drop slot.

Run from the repository root with Python, Capstone 5.0.7 and the locked
Linux x86-64 Rust toolchain. The build takes a new scratch directory.
Verification can use the preserved capture without rebuilding.

```sh
p=research/work-items/RE-009-i3910-dep-indirect-data
sha256sum -c "$p/INPUTS.sha256"
nice -n 19 bash "$p/build.sh" work/indirect-probe
python3 -B "$p/verify.py" --registry
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

