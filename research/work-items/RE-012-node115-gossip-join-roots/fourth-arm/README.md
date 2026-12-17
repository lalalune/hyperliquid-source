# RE-012 #3927 — When does join restore absent gossip roots?

Node-runtime, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base 76bc8a1da7be090fd8c03e1ac6c0b38a44296f76.
The [before replay](before.log) of 07fa1b9ada9a2acf3ea9264ceff8619d5b3bf186
checked the destination of H+3 but started its path walks after preparation.
Here H is 1 shifted left 63 bits. Addresses are hexadecimal ELF VAs.
File offsets subtract 1000 for text, 2000 for data.rel.ro and zero for rodata.

## Observations

[GNU disassembly and data](trace.log) and [relocations and LLVM checks](offline.log)
show caller 2b41c4a clears +fe2, i.e. +f8a of the child at +58.
Table 603fc4 entry zero lands at 2adce92. With normal call returns the
following tests short-circuit in order.

| Test | Edge into fallback | Otherwise |
| --- | --- | --- |
| 2adced4 via 64e0950, AL zero | 2adcedc to 2add148 | call 26a3610 with the same path |
| 2adceef result, AL bit zero set | indirect drop at 2adcf05 then jump 2add148 | 2add0e5 reads [RDX+28] through R14 |
| 25d3f20 result at stack+20 equals H | 2add11d falls through, releases temporary home and calls 2a9ff60 before 2add148 | 2add8e6 continues to 64e73a0, storing the result at +90 and setting +f89 |

All fallback edges conditionally free the path, form H+3 in R14 at
2add160..16a, clear +f89 and jump past the stack reload to 2add8cc.
Output words zero and two both receive H+3. The middle R15 is incidental
(including H on the lookup miss). Poll state becomes 1 at 2adfcfd.
Caller table 604a1c index 3 lands at 2b421e6, replacing the first word
with H from R15. Via the [parent startup transfer](../README.md) this
makes NEG at 5644ff1 overflow, so JNO falls through to the
override_gossip_config.json check at 5645036. An explicit zero length
would take JNO instead.

## Interpretation and limits

The descriptor at 64479d0 resolves to abci_state. The length and XORs at
2c7d60d..631 select rmp, with formatting at 43d024 and 44f615 indicating
a hyperliquid_data/abci_state.rmp suffix. The helper at 1500d20 tests
mode masked by f000 against 8000 and has a false return on metadata error.
Thus absence, nonregular files and failed metadata can share the first edge.
The second edge includes a reader error (26a364a via 26a36c6 to 26a37d3).
The passed location at 64479e0 resolves to node/src/local_abci_state.rs.

The third edge includes failure to find an eligible exact checkpoint.
16929b0 and 25d3f62 reference the evm_db_hub_slow/checkpoint suffix.
2add103 supplies the +28 word as argument three, saved at 25d3f31 and
reloaded at 25d4962. The [exact scan](../../RE-017-restore-checkpoint-exact-match-115/README.md)
compares each 32-byte row's last word at 25d49cf and rejects H in the
first word even on equality. Empty and exhausted scans write H at 25d4aa7.
A miss alone cannot distinguish these from the error store at 25d40a7.

## Reproduce

From repository root on Linux x86-64 with the parent commit available:

```bash
set -eo pipefail
d=research/work-items/RE-012-node115-gossip-join-roots
p=$d/fourth-arm
git show 07fa1b9ada9a2acf3ea9264ceff8619d5b3bf186:$d/trace.py >work/j8parent.py
python3 work/j8parent.py >work/j8baseline
git show 07fa1b9ada9a2acf3ea9264ceff8619d5b3bf186:$d/edges.txt | diff - work/j8baseline
python3 "$p/trace.py" | diff - "$p/trace.log"
bash "$p/check.sh" | diff - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The walk uses decoded branch targets with synthetic return values and
cleanup flags. All 128 combinations passed and six decoded instruction
mutations were rejected. LLVM independently checked eight destinations.
These counts include unreachable combinations. No captured execution,
Rust change, byte comparison, normalization or gate claim. Resume states,
unwinding and helper internals remain outside this slice. Next distinguish
which scan errors return H and which terminate before returning.

The archived output includes tool versions. For a byte-for-byte replay
use the listed versions. With a different toolchain compare the version
headers separately and check every instruction and result.
