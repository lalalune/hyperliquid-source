# RE-007 #3916 · Checking a token genesis update against the clearinghouse

Component `risk`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `3a2ab957b183a2955a8848616ff36a956d078d9c`.
All addresses are ELF virtual addresses. Ends are exclusive.

Does [the spot clearinghouse](../../../src/clearinghouse/src/spot_clearinghouse.rs)
return the same outcome and exact diagnostic as the instructions at
`0x3bfa400..0x3bfa80f`? The [earlier harness](../RE-007-node115-genesis-checks/)
established the body with a five-byte search wrapper. It did not exercise
the clearinghouse implementation against those instructions. This packet
checks that implementation, the layout probe and the input that reaches
the target search. It adds no window or gate.

## Evidence

- Change types: non-ui
- Proof of change: [genesis_cases.py](genesis_cases.py) interprets the validator,
  its ring search, tree clone and consuming iterator on synthetic inputs.
  [genesis_tests.rs](genesis_tests.rs) compares each resulting decision with
  both [the Rust probe](genesis.rs) and an unchanged copy of the clearinghouse
  module, including the diagnostic variant and all message bytes.
- Runtime logs: [offline.log](offline.log) records ELF and object bytes,
  relocations, tool versions, coverage, corruption controls and host tests.
  The only programs built here that execute are the reconstructed Rust tests.
- Test results: on the reference revision with this packet, two fresh Linux
  object builds agree. All six Rust tests pass. Both Rust implementations
  agree on 5,850 interpreted cases. Mutating the upper bound in the
  clearinghouse or any of three predicates in the probe fails the test.

Run from the repository root with Python 3.12, Capstone 5.0.7, pyelftools
0.33 and Rust 1.95.0 with the x86_64-unknown-linux-gnu standard library.

```sh
p=research/work-items/RE-007-risk-spotbalance-115
rustfmt +1.95.0 --edition 2021 --check "$p/genesis.rs"
python3 -B "$p/prove.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The log uses aarch64-apple-darwin for the test executable. The comparison
uses `rustc +1.95.0 --target=x86_64-unknown-linux-gnu --edition=2021` with
four codegen units, opt-level 3, overflow checks and object emission.
[prove.py](prove.py) records the full options, including the standard
library path remap. It checks the output against the committed files.
Initial export uses `--write` and the same consistency checks.

## Observations

The calls at `0x2c55b30`, `0x55c90f0` and `0x55c9ee0` resolve through
`0x64e7d28` to this FDE. All 225 instruction starts were visited across
the ordinary and exceptional cases. A successful return writes `0x1a2`.
The three refusals write `0xee` and return the following string ranges.

| First applicable condition | Address | Bytes | Cases |
| --- | --- | ---: | ---: |
| Present batch with more than 1,000 changes | `0x7bafff` | 38 | 1,170 |
| Present batch and either nonempty balance slice | `0x7bafa2` | 93 | 3,375 |
| No batch and a user key in the token's set | `0x7bb025` | 162 | 84 |
| Accepted | — | — | 1,221 |

An empty but present batch still excludes both balance lists. The search
at `0x4555b00` looks through the wrapped ring. The tree cases exercise
both child pointers and an internal key. The set at row offset 64 has
zero, three or twelve keys. Even an empty user list can take the clone
path through `0x391c6a0`. The membership check compares 20 bytes at a
48-byte stride. The [later balance writes](../RE-007-i3916-risk-genesis-writes/)
operate on different rows. The amounts in the logical interface are
irrelevant to this check.

The matrix combines three outer map shapes, three set shapes, five keys,
thirteen user lists, two existing-token lengths and five batch states.
Each normal return must leave the input region intact and release every
cloned node. Three inconsistent root cases and nine allocation failures
are checked separately at the panic and allocation boundaries. The four
instruction mutation trials change the 1,000-entry boundary or reverse
the membership decision. The allocator, release, memcmp and exceptional
exits are modeled. Clone, iterator and search run in the interpreter.

## Comparison and limits

The unplaced compiler body matches the [previous raw file](../RE-007-node115-genesis-checks/bodies.bin)
and its ten bindings. It agrees at 1,000 of 1,039 bytes, including all
999 outside the ten four-byte RELAs. [records.json](records.json) retains
their offsets, symbols, kinds, addends and resolved targets. [placed.bin](placed.bin)
uses the observed #115 destinations, with displacement calculated as
destination plus addend minus field address. This accounts for the full
1,039 bytes without inferring a linker layout. [frames.bin](frames.bin)
holds the 80-byte compiler FDE at `0xe4fa30` after checking its CIE
at `0xca6ed8` and placing both references. [messages.bin](messages.bin)
contains 293 bytes extracted from compiler sections in diagnostic order.

The stand-alone search now agrees on all 311 code bytes. Its unwind
program differs. The clone is 944 bytes versus 968 and the iterator step
is 944 versus 938. The helper bodies and differences remain in the log.
The enum envelope and 28 opaque bytes after each address are layout
choices. The interpreter checks exceptional exits before unwinding.
A remaining question is whether a single compilation also reproduces the
clone and iterator and their unwind programs. No recovery of the original
source types, linked node or complete component is implied.
