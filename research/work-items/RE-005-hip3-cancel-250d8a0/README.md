# RE-005 #3912 — Hip3StarProxyOperation cancel buffering

Component action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 393a0a1a4f with the lane's
[Cancel vector packet](../RE-005-cancel-content-25089b0/README.md).
Static only. The question is which variant uses those two vector
specializations, and when it includes the field f.

## Evidence

Half-open ELF virtual addresses in .text, file offsets VA minus 0x1000.
Each selected extent is one complete target FDE.

| Inferred error type | VA | FDE | Raw | Outside RELA | Vector callee |
|---|---|---|---:|---:|---|
| serde_json | 0x250d8a0–0x250dbea | 0x111dc00 | 765/842 | 762/762 | 0x25089b0 |
| rmp_serde | 0x250df00–0x250e294 | 0x111dcf4 | 839/916 | 836/836 | 0x250c230 |

The blocks at 0x28c0d70 and 0x28c1400 advance the input by eight,
place the pointer on the stack and pass the 22 bytes Hip3StarProxyOperation
at 0x5ff80c, index 3 and the six bytes cancel at 0x5ff202. Calls at
0x28c0d99 and 0x28c1429 select the respective rows. See the 46-byte
blocks in [census.json](census.json).

Both read byte +24 from the payload. For the two boolean inputs the
allocation is 80 or 160 bytes. Compare with 1 and subtract with borrow
from 2 yields the corresponding capacity of one or two. The CancelAction
name is at 0x5f20f6. Calls at 0x250d959 and 0x250dfb9 pass the 21-byte
UnvalidatedCollection name to the vector writers. A tag comparison against
0x1c distinguishes their error result. The success path boxes the result
as UnvalidatedVec and writes cancels. On zero the second field is absent.
On one it writes the key f and the true boolean (the 0x100 little-endian
word includes the tag). The final structure is boxed for the variant.
These observations concern serde's intermediate Content representation.

## Implementation and comparison

[driver.rs](driver.rs) uses a generic default comparison to compute the
field count and two equivalent boolean checks for emission. In the generic
build the second check also uses the default comparison. That reproduces
the JSON specialization. Directly testing the flag reproduces MessagePack.
The opposite builds are controls. The direct JSON writer reorders two
stores and disagrees at six fixed bytes despite having the same length.
The generic MessagePack body is 1150 bytes. Neither is registered. Both
controls are retained verbatim in the census.

Two clean builds reproduced the raw objects and comparison records.
Only the twenty four-byte PC32, PLT32 or GOTPCREL operands per body,
each with addend -4, are masked. The verifier checks all local and target
destinations, including GOT pointees and the _Unwind_Resume import.
The actual vector callees are selected by relocation symbol and confirmed
against the full raw objects from the previous packet, with linked
addresses, literals and unwind checks. They receive no additional credit.
CIE and FDE bytes agree outside the personality displacement, CIE distance,
initial PC and LSDA pointer. Both 60-byte exception tables including
padding agree. One-byte truncation and extension fail. A low-bit change
at each byte fails comparison or changes the resolved destination.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Cargo 1.95.0, Python 3.12.3 and pyelftools 0.33, use fresh directories.
The build reuses the vector packet's locked offline build of the RE-010
harness dependencies, including the private copy of serde 1.0.229
with shared growth functions. The driver uses optimization level 3,
overflow checks, four codegen units and ThinLTO. Neither ELF is run.

```sh
p=research/work-items/RE-005-hip3-cancel-250d8a0
bash "$p/build.sh" work/proxy150a
bash "$p/build.sh" work/proxy150b
python3 -B "$p/census.py" --builds work/proxy150a work/proxy150b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -M intel --start-address=0x250d8a0 --stop-address=0x250dbea artifacts/node/115/hl-node
objdump -d -M intel --start-address=0x250df00 --stop-address=0x250e294 artifacts/node/115/hl-node
```

Add `--write` to the paired check to regenerate bodies.bin and census.json.
On a base missing the two parents use `python3 -B "$p/register.py"` and
`make catalogue`.

## Results and limitations

Two selected serde dependency windows, both relocation-qualified, zero
raw equal and zero unmatched. Totals are 1604/1758 raw and 1598/1598 fixed.
See [offline.log](offline.log). No first-party credit or gate change.
The profiles are experimental. Exact source spelling, allocator identity
(malloc 178 vs 194 bytes and sdallocx 152 vs 165), cleanup closure,
personality equivalence, global placement and runtime behavior remain
open. Neither body uses vtable dispatch. Next check whether the other
buffered proxy arms use the same omission rule.
