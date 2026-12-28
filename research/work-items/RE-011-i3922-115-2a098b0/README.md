# RE-011 #3922 — eth_call override refusal in 0x2a098b0

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`, evm-rpc. New MIT Rust probe.
[State overrides](../RE-012-i11361-state-overrides/README.md) already observes two
bytecode replies. This comparison recovers the split selector tables including
the middle entry and checks the inner text layout before reply conversion.

## Observations

All addresses are ELF VAs. Header lookup gives FDE 0x1169474, CIE 0x103d604
(zPLR, R=0x1b), PC-relative start 0x2a098b0 and length 5129 ending at
0x2a0acb9 exclusive. The current catalogue labels caller 0x2a4dc20 but
has no comparison starting at this worker. See [call path](../RE-011-eth-call-path-115/README.md).

* At 0x2a0a359 the output of 0x2a2ffe0 starts at rsp+0x8b. Tag 2 continues.
  Other even tags take 0x2a0a688. The next byte indexes two qword arrays
  with stride eight. These three indices are premises, with no local range
  check or claim that every entry can be selected by requests.

|Index|Length at 0x602e58 + 8i|RELATIVE addend at 0x6445a70 + 8i|Raw text|
|---|---:|---|---|
|0|28|0x941d03|Eip7702 is not 23 bytes long|
|1|36|0x941d1f|Bytecode is not starting with 0xEF01|
|2|28|0x941d43|Unsupported Eip7702 version.|

* At 0x2a0a6d5 the worker passes (rsp+0x410, pointer, length) to
  0x2b7bd40. The initial words are (0,1,0). Positive lengths take the
  reserve call 0x231e050, then memcpy via slot 0x64df508 and a length
  increment. The helper returns AL=0 normally. Its catalogue label mentions
  serde_json, but this path copies bytes without quoting or adding a prefix.
* On ordinary cleanup return via 0x2a0a869, the saved first argument
  (0x2a098c7, 0x2a0a8a8) receives qword 0x8000000000000002 at +0,
  byte 0x1e at +0x10 and the three words via rbx/r15/r12 at
  +0x18/+0x20/+0x28. The odd arm instead sets 0x11 at 0x2a0a683.

## Inference and limits

The helper's subtraction, destination and update identify capacity, pointer
and length in that order under normal reserve and SysV ABI assumptions.
TextFields models only a prefix. Other stores through +0x68 do not establish
live fields on this arm. No allocator, drop, full object size, prefix-error
reachability, downstream RPC translation or worker body equivalence is claimed.

## Evidence

From the repository root on macOS arm64 with Python 3.12.14, Capstone 5.0.7,
pyelftools 0.33 and installed Rust 1.95.0 with Linux x86-64 target, run

```sh
p=research/work-items/RE-011-i3922-115-2a098b0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 "$p/replay.py" | diff -u "$p/offline.log" -
```

[Raw offline log](offline.log) contains selected instruction bytes, both
object hashes, compiler commands, relocations and controls. Only temporary
objects are built. Default -O yields a 12-byte PC32 pointer table, a mismatch.
Adding -C relocation-model=static yields three R_X86_64_64 entries with zero
addends and 24 zero placeholder bytes as in the unrelocated target. With
the first literal placed at observed 0x941d03 and the remaining literals
packed consecutively in selector order, all three resolved values equal the
target dynamic addends. Both builds match 92 literal bytes and 24 length
bytes without masks. Object and dynamic relocation types differ. The placement
is conditional, with no inference of original compiler flags or linker layout.
The Rust offsets and constants match the selected stores. Altering lengths,
swapping equal-length messages, reversing addresses and aliasing the length
offset each fails independently. Next compare this arm in an enclosing Rust
worker with cleanup paths. No window registration or gate change.
