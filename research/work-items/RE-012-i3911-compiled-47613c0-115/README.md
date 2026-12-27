# RE-012 #3911 · What can the AlertConfig error operands identify?

Transport review of Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c, checked against
8bf9867cbffe32a5f335b85e251438a00fc1a71a. All addresses are ELF VAs.

**The declaration file is unresolved.** The new comparison follows both
formatter arguments out of one independently linked diagnostic. ThinLTO
replaces the object's 19-byte external forwarding method with the exact
23-byte method through the model's own vtable. It also reproduces the
numeric chain through pad_integral. The same chain survives a change
from usize to u64. This explains why the census's usize reference can
agree with the u64-labelled body at 0x1689420. Neither name uniquely
identifies the source type here.

## Evidence

At 0x4773b90 the MessagePack path calls map, string and unsigned writers
at 0x4773cde, 0x4773d08 and 0x4773d22. It and the pretty writer load
the same 27-byte key as the reader containing 0x4762504 and 0x4762aa4.
The latter call enters 0x47613c0. Direct RIP references across both
save bodies and the diagnostic omit the holder's Location 0x64b6f68.
The reset at 0x59db700 provides the positive control for
net_utils/src/rate_limiter.rs line 131 column 20. This bounded test
cannot exclude indirect or erased uses. Retain the probable T3 result
in RE-001-node115-transport-alert-dec27 on latest main.

[Baseline](baseline.log) compares the original harness and object at
79/100 raw and prior target-assisted placement at 100/100. The
[linked replay](linked.log) uses no target placement. Four-byte fields
come only from retained .rela.text PC32, GOTPCREL and PLT32 records.
Each extent checks an actual FDE against a linked STT_FUNC.

| Start | Body | Raw | Outside fields |
|---|---|---:|---:|
| 0x47613c0 | invalid length | 76/100 | 76/76 |
| 0x4785e10 | Display adapter | 16/16 | 16/16 |
| 0x5c4f180 | Expected method | 23/23 | 23/23 |
| 0x1689420 | decimal Display | 258/266 | 258/258 |
| 0x167e9d0 | pad_integral | 1243/1265 | 1237/1237 |

The descriptor and table at 0x6496320 and 0x6496330 resolve through
RELATIVE entries to the singular 33-byte text and the method. OtherConfig
keeps the caller outside its six fields but fails the text comparison.
The model also checks the format template and all 100 digit pairs.
The report sink is unresolved by design. Its six-byte stub differs from
0x4761680. The seven pad_integral references, dynamic writer destination,
unwind equality, whole linkage and runtime behavior remain open.
These bodies already have individual comparisons, including the terminal
in RE-002-node115-json-serde-format-link. No new coverage, assignment
or gate change. Transport identity remains false.

## Reproduce

From repository root on macOS with Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and installed Rust 1.95.0 Linux x86-64 target and rust-lld.
[replay.py](replay.py) builds [probe.rs](probe.rs) in temporary directories
and reads ELF data only. No Cargo, loading or execution of generated code.
The two primary links must be byte-identical. Logs include commands,
hashes, raw slices, field offsets and controls.

```sh
set -eo pipefail
p=research/work-items/RE-012-i3911-compiled-47613c0-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
for m in baseline linked; do
  python3 -I "$p/replay.py" "$PWD" "$m" | diff -u "$p/$m.log" -
done
```
