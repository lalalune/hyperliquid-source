# RE-011 #3922 • Positional eth_feeHistory count

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [parent](../README.md) covered admission in hl-node. Here the question
is which count strings reach the empty or populated result in the separate
`src/evm-rpc/src/handlers.rs` path. Its generic quantity parser required
one to sixteen hex characters and admitted a leading plus after the prefix.

## Observations

[Raw bytes and controls](static.log) use half-open linked ELF virtual
addresses with no masking. The [registration](../../RE-011-node115-fee-history-registration-binding/README.md)
and [empty result](../zero-count-3922/README.md) packets supply the method
binding and the success envelope. The positional call order matters here.

* The opening bracket at 0x2d0c16d branches to 0x2d0c37b. After consuming
  it the poll calls 0x1d6c8e0 at 0x2d0c40b. A quote at 0x1d6c940 sets
  BPL to one. The call at 0x1d6c96b reaches 0x29ffb40. Its quote branch
  at 0x29ffbcc leads to the string reader, then 0x29ffd37. Exact `0x0`
  bypasses conversion at 0x29fffdc. Other strings call 0x29fe020 at
  0x29ffd6a. Tag 5 selects the value at stack +0x30 and 0x29ffdaf
  writes it to output +8 with tag zero.
* 0x29fe020 selects 10 by default or 16, 8, 2 for case-insensitive
  0x, 0o, 0b. Decimal accumulation skips 0x5f at 0x29fda0d and checks
  the high word on combining groups at 0x29fda86 and 0x29fdad7.
  0x29fd480 scans power-of-two digits backwards. Empty input jumps
  to zero at 0x29fd557. The byte 0x2b fails the character tests at
  0x29fd4c0..0x29fd4eb. Beyond 64 bits 0x29fd56a and 0x29fd5b4
  allow underscores and zero digits. For octal crossing bit 63,
  0x29fd53f checks the excess bits of the digit itself.
* The quoted success at 0x1d6c99e returns the value through RBX and
  output +8. The outer poll reads stack +0x28 into R14 at 0x2d0c59a,
  stores tag 3 and R14 at +0x70/+0x78, and copies that pair to +0x130.
  The branch at 0x2d0cc9b reaches 0x2d0c215, loading +0x138 into R15
  before parsing the selector. 0x2d0c755 stores R15 at +0x208, offset
  +0x38 from the object copied at 0x2d0c7c1. Slot 0x64455a8 resolves
  to 0x2a1fd20. Its state-zero path reads +0x38 at 0x2a1fd5f, saves
  RAX at +0x90 and tests it at 0x2a1fe68.
* Zero goes to 0x2a1ff90. The 0x8000000000000000 word at stack +0x18
  feeds success +0x60 at 0x2a20a27. NEG/JO at 0x22e0aa6 skips reward.
  For positive counts an empty percentile array branches at 0x2a20094
  to the five-block cap. For explicit height 6 the increment and
  subtraction at 0x2a1fefd and 0x2a200d7 yield oldest 7 minus the
  capped count. The [whole future](../../RE-011-node115-fee-history-whole-future/README.md)
  establishes one empty reward array per selected block in this case.

## Reconstruction and checks

A checked left-to-right u64 fold implements the inferred magnitude rule
without allocating a separator-free string. Only feeHistory uses it.
The handler tests in `src/evm-rpc/tests/fee_history_handler.rs` cover
zero with descending percentiles, one through five returned rows, octal
and decimal u64 boundaries, invalid digits and excess nonzero bits.

[Before](before.log) on bfea22c21ce8bed0901fc32c44b49961e02ed5a5 plus
the new tests, all three failed. [After](after.log) on
514d848c37fd4c689739e49fc3a56dbcf36e340f plus the patch, all passed.
Both bases have evm-rpc tree ce3e61e486637c0cc39a9dd17a3103223526dddb.
Logs begin at the Cargo test runner line. Repeat from the repository root.

```sh
CARGO_TARGET_DIR=$PWD/work/w7/target cargo +stable test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test fee_history_handler positional_count -- --test-threads=1
```

[Related checks](related.log) passed 28 Rust and 33 Python tests.
Stable rustfmt still reports the same six pre-existing differences in
handlers.rs on both versions. The modified test file passes.

```sh
set -e
uname -sm
cargo +stable -V
rustc +stable -V
python3 -V
python3 -B -c 'import capstone; print(capstone.__version__)'
objdump --version | head -1
sha256sum artifacts/node/115/hl-node src/evm-rpc/{Cargo.lock,src/handlers.rs,tests/fee_history_handler.rs}
rustfmt +stable --edition 2021 --check src/evm-rpc/tests/fee_history_handler.rs
python3 -B -m unittest tests.test_evm_fee_history115
CARGO_TARGET_DIR=$PWD/work/w7/target cargo +stable test -q --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test fee_history_handler --test fee_history_zero_count --test fee_history_result --test fee_history_future_native --test fee_history_native --test fee_history_block_native
```

Reproduce static.log with the parent digest and FDE checks. Each span
decodes completely. The last four checks mutate only local instruction
copies. For manual review use `objdump -d -Mintel --start-address=0x1d6c8e0 --stop-address=0x1d6ca06 artifacts/node/115/hl-node`
and substitute the selected bounds above.

```sh
python3 -B - <<'PY'
import hashlib, runpy
v = runpy.run_path("research/work-items/RE-011-node115-fee-history-request-admission/verify.py")
data = v["data"]
print("Linux x86-64 #115", hashlib.sha256(data).hexdigest())
print("ELF VA start-end (exclusive), raw hex")
for span in """
2d0c16d-2d0c176 2d0c38b-2d0c391 2d0c3fe-2d0c41f
1d6c940-1d6c977 29ffbc8-29ffbd2 29ffcc2-29ffcf9
29ffd37-29ffd76 29ffdaa-29ffdba 29fffdc-29fffe3 2a00020-2a0002f
29fe020-29fe09c 29fd480-29fd5d4 29fd990-29fda12
29fda30-29fda96 29fdac0-29fdaed
1d6c99e-1d6c9b9 1d6c9ef-1d6c9f6 2d0c59a-2d0c5a7 2d0c642-2d0c667
2d0cc03-2d0cc2c 2d0cc65-2d0cca1 2d0c215-2d0c237 2d0c755-2d0c75d
2d0c7b1-2d0c7e7 2a1fd5b-2a1fd6f 2a1fdd9-2a1fddb 2a1fe39-2a1fea6
2a20090-2a2009a 2a1fef2-2a1ff06 2a200c1-2a200e1
2a1ffca-2a1ffdc 2a1fff8-2a20002 2a20a22-2a20a2f 22e0aa6-22e0ac5
""".split():
    a, b = (int(s,16) for s in span.split("-"))
    assert any(lo <= a < b <= hi for lo,hi in v["extents"])
    raw = v["read_va"](data, a, b-a)
    assert sum(i.size for i in v["md"].disasm(raw,a)) == b-a
    print(span, raw.hex())
for site, target in [(0x2d0c40b,0x1d6c8e0), (0x1d6c96b,0x29ffb40),
                     (0x29ffd6a,0x29fe020), (0x2a1fe6b,0x2a1ff90)]:
    opcode = "0f84" if site == 0x2a1fe6b else "e8"
    assert v["relative"](site, opcode) == target
    print(hex(site), "->", hex(target))
assert v["relocs"][0x64455a8] == 0x2a1fd20
print("poll relocation 0x64455a8 -> 0x2a1fd20")
for site, size, expected in [(0x1d6c96b,5,"call 0x29ffb40"),
                             (0x29fe062,5,"mov ecx, 0xa"),
                             (0x29fd4e1,4,"cmp r11b, 0x5f"),
                             (0x2a1fe8b,4,"cmp rax, 5")]:
    def decode(raw):
        i, = v["md"].disasm(bytes(raw), site)
        return i.mnemonic + " " + i.op_str
    raw = bytearray(v["read_va"](data, site, size))
    assert decode(raw) == expected
    raw[-1 if size == 4 else 1] ^= 1
    assert decode(raw) != expected
    print(hex(site), "rejected", decode(raw), "expected", expected)
PY
```

Only static reads and offline source tests were used. No binary equivalence
or progress claim. Named objects still fail the generic array dispatch
in evm-rpc. Detailed conversion error data, escaped string reader parity
and named argument routing remain open. The next trace should connect
the named visitor's return slots to 0x2d0c445.
