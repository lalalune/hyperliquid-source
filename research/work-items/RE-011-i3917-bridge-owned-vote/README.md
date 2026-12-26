# RE-011 · #3917 · Withdrawal vote writers with published MessagePack libraries

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inputs at `6085dd8fa5fde9b08d9656354fdce13d1ee2c067`. Static comparison only.

## Question and result

Can the owned-vector writer at `0x5afe9a0` be built without changing the
inlining policy in rmp or rmp-serde? Yes, for the complete writer body and
its unwind record. The buffered writer also matches in the same object set.

| #115 call site | Writer FDE start | Bytes equal before placement | Four-byte fields | Bytes equal after placement |
| --- | --- | ---: | ---: | ---: |
| `0x536a58f` | `0x5afe850` | 299/335 | 9 | 335/335 |
| `0x536a85c` | `0x5afe9a0` | 516/548 | 8 | 548/548 |

The [earlier experiment](../RE-011-i3917-bridge-plain-serde-json/) obtained
563 bytes for the second writer. Here the staged probe puts the type
definitions and callers in the binary crate. A local wrapper delegates to
`serialize_newtype_struct` out of line. A second address type used elsewhere
in the probe passes another name through the wrapper. This preserves the
name parameter at the call boundary. These are code generation choices in a
test harness. The original Rust type definitions and attributes are unknown.
Neither the prior probe nor the libraries change. The build checks the
earlier file hashes for rmp 0.8.15 and rmp-serde 1.3.0 before compiling.

## Reproduction

From the repository root with the local #115 artifact and vendored dependencies,
use three fresh directories. The [log](offline.log) records tool versions and
the results for both independent builds, the control and the saved records.

```sh
p=research/work-items/RE-011-i3917-bridge-owned-vote
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in v1 v2; do
    bash "$p/build.sh" "work/$d"
    python3 -B "$p/verify.py" "work/$d/objects"
done
bash "$p/build.sh" work/ctrl control
python3 -B "$p/verify.py" work/ctrl/objects --control
python3 -B "$p/verify.py"
```

Rust 1.95.0, release opt-level 3, ThinLTO, 16 codegen units, overflow
checks on. The existing capture linker saves post-LTO objects. To regenerate
[records.json](records.json), pass `--write` with the first object directory.
It contains raw code, symbols, relocations and both helper bodies. Cross-build
comparison demangles Rust paths without crate disambiguators, strips LLVM
suffixes and compares anonymous literal symbols by contents. No instruction
or operand bytes are masked after placement.

The verifier checks the incoming calls in their caller FDEs and uses the
[previous census](../RE-008-i3926-vote-payment-5afe850/census.json) for
destinations and expected body hashes. Every PC32 literal and PLT32 call
requires a matching offset, kind, -4 addend and zero placeholder. It checks
literal bytes and call target FDEs before computing signed displacements.
This reuses an existing target-derived placement map. Only a fresh object
comparison rechecks the compiled unwind tables. The saved replay checks
the recorded verdict, target extent, placement and bytes.

Removing the wrapper's inline restriction yields 306 and 563 bytes and
fails both extent checks. Flipping one bit at each of the 883 byte positions,
truncating either body, dropping a field or changing call symbols all fail.

## Limits

The address helpers at `0x52f7bf0` and `0x52f15d0` each span 219 bytes.
The probe helpers have equal lengths but differ at 102 offsets outside
their relocation fields, starting at +32. The writer match establishes no
new helper, linked data, vtable or whole-ELF identity. Both writers already
have comparison windows. This resolves the edited-library concern for the
owned writer only and adds no window or gate credit.
