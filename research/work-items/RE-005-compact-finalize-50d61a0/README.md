# RE-005 #3912 · Compact JSON FinalizeEvmContract at 0x50d61a0

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 1d7bf13cce, MIT RE-010 Action harness. The question is
whether the compact tagged writer preserves the token error branch
while expanding the input variant. One complete first-party FDE matches
outside relocations. No additional caller, helper or gate credit.

## Evidence

ELF VAs, ends exclusive. The signed displacement at index 67 in table
0x914b04 selects 0x4d8a106 in 0x4d89700. The block advances RDI by eight,
loads Action, FinalizeEvmContract, type and finalizeEvmContract, then
calls 0x50d61a0 at 0x4d8a165. Both builds reproduce all 80 fixed bytes
of the 100-byte block with the four literal references checked. The
target call displacement is at +2662. The builds put it at +2662 and
+2650 in 9,700-byte callers. The full target caller has 9,714 bytes.

The payload spans [0x50d61a0, 0x50d66b5). It calls 0x5115e30 with
FinalizeEvmContractAction and two fields at 0x50d61c3. The token entry
receives payload+16. After the call at 0x50d6216, the test at 0x50d621b
branches to 0x50d6489 for a nonzero return. The input key goes through
0x50a3510. The two tests at 0x50d62cb and 0x50d62d0 separate three cases.

| Input branch | Observed compact representation |
|---|---|
| Zero | create object containing nonce from payload+8 through 0x508c8e0 |
| Low 32 bits equal one after the zero test | firstStorageSlot string, length 16 |
| Remaining branch | customStorageSlot string, length 17 |

The names and order agree with the [indented writer](../RE-005-i3912-pretty-finalize/).
These cases describe valid variants only. No malformed Rust enum, contract
execution or signing was tested.

## Implementation and comparison

[build.sh](build.sh) stages the locked RE-010 serializer under work/.
The comparison uses the compact Vec writer, takes the addresses of two
map entry functions and serializes the token through an outlined u64
wrapper. In the scratch serde_json 1.0.154, field methods use inline(always)
and input takes the default map entry operations explicitly in order,
serialize_key then serialize_value. The upstream files remain unchanged.
These are sufficient inlining and ABI choices. Original attributes, module
placement and wrapper names remain unknown.

[Object text](bodies.bin), [comparison](comparison.json) and [log](offline.log)
cover one relocation-qualified function and zero raw-equal functions.
Both objects agree exactly. Against #115, 1,189 of 1,301 bytes match raw
and 1,173 of 1,173 fixed bytes agree. The linked raw counts are 1,210
and 1,194. Both linked comparisons match all fixed bytes. The verifier
checks the linked symbol extent, CIE and CFI with no LSDA. All 32 fields
have width four and addend -4. No vtable operand was identified.

* Nine PC32 fields cover eight exact literals and the panic location
  at 0x64a1fb0. The target records serde_json/src/ser.rs line 768,
  column 42. The four added lines shift the scratch RawValue unreachable
  arm to 772, column 42. The location contents differ.
* Of 21 PLT32 calls, three string escapes, 15 reserves and the nonce
  entry match their compiled callees outside nested relocations. The
  two GOTPCREL calls through 0x64e0b08 and 0x64df730 resolve via RELATIVE
  relocations to matching syntax and panic functions.
* The tagged struct call reaches 0x5115e30 (467 bytes versus 983).
  The token entry reaches 0x5079ee0 (486 versus 385). The scratch entry
  calls ContractToken separately. Two other compiled entries match the
  486-byte target but the actual call references neither. The replay
  checks the independent [tagged struct](../RE-005-node115-tagged-serializer-struct/)
  and [numeric field](../RE-008-node115-consensus-bundle-fields/) bodies
  without treating them as same-build matches.

The inline token control has 1,292 bytes and omits the nine-byte test
and branch after the token call. The verifier rejects both endpoint
changes, mutated literals and a flip at every target byte, including
relocation changes through destination checks.

## Reproduce

From the repository root on Linux x86-64, use fresh directories with
the names below. Paths affect linked layout. Python 3.12.3, pyelftools
0.33, GNU nm, rustc 1.95.0 (59807616e), LLVM 22.1.2, ThinLTO, checked
overflow, 13 dependency and three final codegen units. Offline locked
builds only. No driver or captured executable is run.

```sh
p=research/work-items/RE-005-compact-finalize-50d61a0
bash "$p/build.sh" fin28a
bash "$p/build.sh" fin28b
bash "$p/build.sh" fin28c control
python3 -B "$p/verify.py" work/fin28a work/fin28b work/fin28c > work/fin28a/replay
diff -u "$p/offline.log" work/fin28a/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The caller, two helper layouts, nested data and panic paths and final
linkage remain open. Next test whether compiling the token entry in a
separate codegen unit keeps the branch while inlining u64 conversion.
