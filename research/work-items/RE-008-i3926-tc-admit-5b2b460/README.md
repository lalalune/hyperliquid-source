# RE-008 #3926 · Timeout certificate admission at 0x5b2b460

Consensus, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference tree 01977902f9. Static ELF analysis only. No captured or compiled program ran.

## Evidence

Does the state machine keep a timeout certificate when the check fails?
At ELF VA 0x2e0c12f inside [0x2e098e0,0x2e11140) the call through
RELATIVE slot 0x64e8748 passes output at rsp+0x220, input at rsp+0x50
and the address rcx+0x788. This caller also references the Location for
node/src/consensus/state.rs line 550 column 17 at 0x2e0ab42.
The caller compares the output word with 0x8000000000000001.
Equality passes the address of the error at rsp+0x228 to 0x2e0f466.
Inequality jumps to 0x2e0e40f.

The callee is the complete .text FDE [0x5b2b460,0x5b2b4f3).
At 0x5b2b470 the verifier writes a result on the stack. Only tag 0x2e
leads to the 144-byte memcpy. All other tags copy 72 bytes to output+8,
set the error word and call 0x5b1e320 on the input at 0x5b2b4ca.
An unwind from validation also drops the input at 0x5b2b4e0.
The landing pad resumes unwinding and a second failure routes to
panic_in_cleanup. The [log](offline.log) gives caller instructions,
resolved slots, symbols, raw byte differences and unwind records.

## Implementation and comparison

[admit.rs](admit.rs) models this ownership transfer with a by-value Tc
and Rust error propagation. [build.sh](build.sh) adds the wrapper and
its function pointer root to the MIT [batch 24 model](../RE-008-node115-consensus-identity-batch-24/source/).
The compiled calls lead directly to the compared verifier and destructor.
Their types and names are inferred.

| FDE start | Role | Bytes | Raw equal | Equal outside fields | LSDA sites |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x5b2b460 | Admission | 147 | 126 | 123/123 | 4 |
| 0x5960390 | Check | 1304 | 1256 | 1252/1252 | 7 |
| 0x5b1e320 | Drop certificate | 272 | 248 | 244/244 | 4 |
| 0x5b14c20 | Drop timeout signatures | 39 | 32 | 31/31 | 0 |

Only admission is new. Batch 24, exact-copies and fde-twins-foundation
already cover the other three addresses. [bodies.bin](bodies.bin) is
the unmodified wrapper STT_FUNC. [census.json](census.json) records all
four comparisons. The only masks are four-byte object PLT32 or GOTPCREL
fields with addend -4. Placing each at the observed destination reproduces
every target byte. The checker also verifies linked local calls, object
and linked CIE, CFA, personality and LSDA via unwind_compare_115.
Each byte's low bit is flipped separately and rejected by byte comparison
or destination checking. One-byte extensions and truncations fail.
A 47th error variant preserves size and field positions but changes
the success test at offset 24 from 46 to 47.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12, pyelftools 0.33 and Capstone 5.0.7. Use fresh directories.
The initial capture used the same checker with --record.

```sh
set -eu
p=research/work-items/RE-008-i3926-tc-admit-5b2b460
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/tc-admit-5b2b460-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x5b2b460 --stop-address=0x5b2b4f3 artifacts/node/115/hl-node
```

## Limits

The inspection link permits unresolved allocator symbols. Batch 24 uses
stand-ins for stake access, quorum, parallel processing and nested checks.
The comparison binds their boundaries and does not establish those bodies,
the production crate graph, global layout or whole ELF. No gate change.
The next question is how the state caller handles the error after 0x2e0f466.
