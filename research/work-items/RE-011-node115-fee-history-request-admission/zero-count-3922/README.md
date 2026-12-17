# RE-011 #3922 — Zero blocks in the evm-rpc fee history handler

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The dedicated test ran before and after the handlers.rs edit on
`1a23d8a30d1061c3805b6f0fac6b2834cbaa75b3`. The full crate check ran on
`45310432840065fa6a51d9d9dded1b5e721b1bd6` plus this change. The two bases
have identical src/evm-rpc trees. The [parent](../README.md) covers typed
decoding and the separate hl-node service.

## Observations

[Selected original bytes](static.log) use half-open ELF VA ranges, without
masks. The [adapter](../../RE-011-evm-fee-history-115/README.md) supplies
the state tables, poll relocation, literal xrefs and field gates.

* At 0x2d0c755 the decoded count goes to future offset +0x38. State 0
  at +0x2f0 and slot 0x64455a8 select 0x2a1fd20 then 0x2a1fd5b. RAX
  carries the count through 0x2a1fdd9 to 0x2a1fe1d. JE at 0x2a1fe6b
  goes to 0x2a1ff90 before the option test, selector dispatch or lookup.
  The positive path can set BPL to 23 at 0x2a20066 (length or pair)
  or 9 at 0x2a1ff88 (height increment overflow).
* Let S be 0x8000000000000000. Zero clears R15 and puts S at stack
  +0x18. At 0x2a207fb the request vector can be released. R15 differs
  from S at 0x2a2087c, so 0x2a20990 packs the success at stack +0x200
  and 0x2a20a60 copies it out. The first word is zero. Length +0x10
  combines cleared BPL and seven zero bytes. +0x28 comes from the
  cleared XMM slot, +0x40 from R14, +0x58 from stack +0x50 and oldest
  +0x78 from R12, all zero. +0x60 receives S at 0x2a20a27.
* The outer poll receives this at stack +0x1d0. Zero avoids pending
  S+1 at 0x2d0c7f9 and error S at 0x2d0c92f. R13 preserves zero and
  the two payload slices (+8..+0x40 and +0x40..+0x80) follow it at
  stack +0x5e8. The bridge at 0x22d7a70 copies the 128 bytes from
  argument RDX+0x10 to stack +0x150. The envelope takes JNE at both
  0x260b489 and 0x260b506, passing the inline value to 0x22e0850.
* The encoder skips the three optional arrays at 0x22e08ce, 0x22e0a02
  and 0x22e0a42. NEG at 0x22e0aa6 overflows only for S, so JO skips
  the reward writer at 0x22e0ac0. The remaining calls at 0x22e0915
  and 0x22e0a98 take gasUsedRatio and oldestBlock on successful writes.

## Implementation and checks

This maps to the existing default FeeHistoryResult after typed decoding,
before percentile validation and tip access. The same three tests went
from two failures (extra reward and rejected descending pair) to three
passes. One-block requests still reject bad pairs, 101 entries and max
height. Invalid selectors and ill-typed rewards still fail at count zero.

From the root, run with the new test on the base and changed handler
for [before](before.log) and [after](after.log). Logs omit blank lines
and trailing whitespace.

```bash
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=$PWD/work/fee3922/target
cargo test -q --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test fee_history_zero_count -- --test-threads=1
```

[Related checks](related.log) passed 52 Rust and 33 Python tests.
Stable rustfmt reports the same six existing differences on both handler
versions. The dedicated test passes formatting.

```bash
set -e
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=$PWD/work/fee3922/target
uname -sm
rustc -V
cargo -V
python3 -V
python3 -B -c 'import capstone; print(capstone.__version__)'
sha256sum artifacts/node/115/hl-node src/evm-rpc/{Cargo.lock,src/handlers.rs,tests/fee_history_zero_count.rs}
python3 -B research/work-items/RE-011-node115-fee-history-request-admission/verify.py
python3 -B -m unittest tests.test_evm_fee_history115
rustfmt --edition 2021 --check src/evm-rpc/tests/fee_history_zero_count.rs
cargo test -q --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

Recreate static.log with the existing collector. Three in-memory changes
reverse the zero branch, alter S and replace JO with JE. All were rejected.

```bash
python3 -B - <<'PY'
from tools import evm_fee_history115 as fee
raw = bytearray(fee.BINARY.read_bytes())
image = fee.Image(raw)
print(image.digest)
for check in (image.window_rows, image.branch_rows, image.field_gate_rows):
    print(check.__name__, len(check()))
for span in """
2d0c755-2d0c75d 2d0c792-2d0c7fe 2a1fd31-2a1fd67 2a1fdbb-2a1fddb
2a1fe1d-2a1fe8b 2a1ff88-2a20002 2a2004c-2a2006e 2a20090-2a200b4
2a207ee-2a2088f 2a20990-2a20af3 2d0c819-2d0c89c 2d0c8de-2d0c977
2d0c9d8-2d0ca58 2d0ca67-2d0cafb 2d0cb2e-2d0cb43 22d7a84-22d7aec
22d7b0f-22d7b1a 22d7b79-22d7be1 22d7c17-22d7c2f 260b36b-260b371
260b475-260b49c 260b503-260b517 22e085e-22e0887 22e08c3-22e08d0
22e0900-22e0923 22e09fc-22e0a04 22e0a3c-22e0a44 22e0a72-22e0ace
""".split():
    a,b = (int(x,16) for x in span.split('-'))
    image.owner(a,b-a)
    print(span, image.read(a,b-a,executable=True).hex())
for va, bit, check in [(0x2a1fe6c,1,image.branch_rows), (0x2a1ffd6,1,image.window_rows),
                  (0x22e0aab,4,image.field_gate_rows)]:
    i = image.offset(va,1)
    raw[i] ^= bit
    try:
        check()
        raise AssertionError(hex(va))
    except ValueError as error:
        print(hex(va), '%02x -> %02x' % (raw[i]^bit,raw[i]), error)
    finally:
        raw[i] ^= bit
PY
```

Static and offline Rust checks only. No captured execution, wire capture,
compiled-byte comparison or gate claim. Detailed decoder error text and
populated history reads remain outside scope. Next check whether the
in-memory count parser accepts the same radix forms as the typed visitor.
