# RE-011 · #3918 · Dynamic fee transaction dispatch to a MessagePack Vec

EVM Slice B, bx_kg44v4m7_agent-2. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `9f3c547f7`. This packet and fp-evm.json extend the
[Write reconstruction](../RE-011-i3918-evm-tx-write-2331bf0/) to three
previously uncovered Vec specializations. The MIT Rust harness reuses its
layout models, trace sink and expected field order. The verifier imports
its rustc driver, FDE decoder and ELF symbol reader.

## Observations

The envelope at ELF VA 0x2336410 stores each seven-byte variant name in
two overlapping immediate writes. The direct calls below follow those
stores. Each target spans one complete .eh_frame FDE.

| Variant | Call VA | Half-open ELF VA range | Raw equal | Relocations |
|---|---|---|---:|---:|
| Eip1559 | 0x2336698 | 0x23326f0..0x2332ab2 | 889/962 | 22 |
| Eip4844 | 0x233670c | 0x2333450..0x2333849 | 940/1017 | 24 |
| Eip7702 | 0x2336620 | 0x2333850..0x2333c2a | 911/986 | 23 |

At 0x2333465 the Eip4844 body reads the flag at +27. It emits 0x8b for
named fields and 0x9b for compact output. The other bodies use counts
nine and ten. All three inline the fixstr keys chainId, nonce and gas and
call 0x29feb10 on copies of the u64 values. The fee keys instead pass
through 0x25e8bf0. Eip4844 calls 0x233a3b0 for hashes and 0x233a4f0 for
the blob fee. Eip7702 calls 0x2339e80 for authorizations.

## Interpretation and limits

A single computed marker and forced inlining of the key writes produced
953, 1,008 and 977 bytes. Separate map and array writes and allowing rustc
to inline the short-key function reproduced the observed capacity checks.
The harness treats the flag as bool and exercises a second Vec element
layout to retain the general reserve ABI. The trace models out-of-line
codecs and records failures. Only the marker and short keys are written
directly to the buffer. Original nested types, leaf behavior, unwinding,
link placement and integrated wire output remain open. Next compare the
Eip2930 Vec body at 0x2332ac0. No gate change.

## Evidence

Change types: non-ui

Proof of change: Three relocation-qualified matches, zero raw-equal bodies.
2,740/2,965 raw bytes and 2,689/2,689 non-relocation bytes agree. The 69
four-byte operands are PC32 key references or PLT32 direct calls. The
verifier checks one bijection across all three bodies, including 12 code
destinations and four complete key sections. No jump tables occur.
[records.json](records.json) retains raw differences, bindings, relocation
offsets and hashes. bodies.bin concatenates unmodified STT_FUNC sections.

Test results: Three tests check both modes, nine initial capacities, prefix
preservation, order, values and failure at each external event. Recompiled
count, same-size literal and wrong-callee controls all fail as expected.

Runtime logs: [offline.log](offline.log) records the commands, tool versions
and rebuild. The driver emits a binary-crate object with rustc 1.95.0,
edition 2021, -O and one codegen unit. No captured code runs.

From this directory with pyelftools 0.33 installed, run

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```
