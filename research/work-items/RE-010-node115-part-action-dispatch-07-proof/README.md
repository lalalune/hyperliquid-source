# RE-010 #3924 — How does tag 0x9e admit two named scalar updates?

Action dispatch, part-action-dispatch-07. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are ELF virtual addresses. Source is the commit containing this
packet over 0010df541247368a9c7a766b44da5b31c066b551. The named admission crate previously projected counts only.
The seed list is empty. The preceding [named field trace](../RE-010-node115-oracle-named-admission/README.md)
and [lookup trace](../RE-010-node115-oracle-admission/README.md) supply the decoded
layout and prior gate premises.

## Reproduce

From the repository root on Linux AMD64, with the versions in offline.txt, run

```sh
p=research/work-items/RE-010-node115-part-action-dispatch-07-proof
s=src/node115-oracle-named-admission
python3 "$p/verify.py" >work/replay07
cmp work/replay07 "$p/offline.txt"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/target07 -- --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: 10 tests including 3 new integration tests. The first development
build failed with E0277 on an inferred i32 closure error. An explicit u16 result
fixed it. The locked command above passed.

Proof of change: [offline.txt](offline.txt) contains the FDE checks, selected
raw instructions, relocation targets, altered-input failures and Rust comparison.
[tests.txt](tests.txt) records the offline Cargo test stdout.

Runtime logs: offline only, RE-010 #115, commands and digest above.

### Observations

The caller at 0x552ff61 calls the 3084-byte FDE starting at 0x54cd990.
Following the 0x1a2 gate, the optional descriptors use an overflow test on
zero minus the first marker and an equality test against signed minimum on
the second. Their unsigned limits use jae 101 and ja 100 respectively.
Both indirect calls through 0x64e4e60 resolve to 0x43099f0. A non-0x1a2 word
goes to 0x54cde2e and AX is stored at 0x54cde96.

Both success paths stage 16 bytes from result +4 and pass EDX=2, ECX=6
through 0x64e6468 to 0x421e9d0. Failures branch to 0x54ce26b or 0x54ce3a2
and converge at 0x54ce407. That path falls through to 0x54ce48d, also reached
by zero qwords at result +8, directly or via 0x54ce4ff. The final word at
0x54ce4f5 is 0xad. Nonzero paths pass stack words 0 and 0x100 by address
with the respective qwords in RDX to 0x4dd9bd0. Both oracle count paths
allow 10000 before the external count must be below 10001. Excess yields 0x158.

## Implementation and comparison

I interpret these as ordered parsing, scaling and temporary map insertion
arguments. Counts::admit returns named nonzero values or the first error word.
The crate retains no runtime dependencies. Parsing and scaling are supplied
by the caller. The tests exercise l1-shared's decimal_scaler (mode 2 interpreted
as half-even) with ties, negative, zero and the scaled maximum and its successor.
Its dev-only path dependencies are agent-erase-state and daycount-date.
The downstream clearinghouse re-export is unchanged.

Capstone x86-64 Intel syntax and pyelftools check selected instructions,
PC-relative FDE fields and RELATIVE slots without normalization. The driver
builds the actual library and probe with rustc. The independent static model
uses decoded bounds, keys, arguments and failure words. It compares 3600
traces across absent, empty, limit, excess and high-bit counts and simulated
parser failure, scaler failure, zero and positive outcomes per invocation.
Changing jae to jb, six digits to seven or 0xad to 0xac independently fails
the operand checks after authenticating the original ELF.

## Results and limitations

Zero trace differences. This checks the selected CFG with normal helper returns.
It does not execute the capture, validate descriptor pointers, parse text,
reproduce error payloads, mutate a map or prove state writes. No compiler
identity, registered bytes or gate change claimed. Next trace the downstream
consumption of the temporary entries after 0x54cdf3b.
