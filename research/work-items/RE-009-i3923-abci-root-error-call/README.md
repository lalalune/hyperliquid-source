# RE-009 #3923 · ABCI root digest and its called error destructor

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f27ca4a76` plus the [digest probe](../RE-009-i3923-abci-root-digest/digest.rs)
at SHA-256 `8f9a3236b9785d5168ae8cbdb736749fc91a7136605dd24ef795c2f3b99a502d`.
Can one build reproduce both sides of the error-disposal call? The
[original comparison](../RE-009-i3923-abci-root-digest/README.md)
found a qualifying destructor only in another code generation unit.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
Python 3.12, pyelftools 0.33 and Capstone 5.0.7, use a fresh scratch path.
The script copies the existing MIT harness manifest and lock, writes only
the original digest.rs as src/main.rs and compiles twice with the extra
LLVM option shown in [offline.log](offline.log), then once without it.
All builds use ThinLTO and checked arithmetic. Unresolved external hex
formatting is allowed for static linking. No probe or capture is executed.

```sh
p=research/work-items/RE-009-i3923-abci-root-error-call
q=research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness
cargo +1.95.0 fetch --locked --manifest-path "$q/Cargo.toml"
python3 -B "$p/join.py" --out work/root-error-call >work/root-error-call.log
diff -u "$p/offline.log" work/root-error-call.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x41c6ff0 --stop-address=0x41c70c1 artifacts/node/115/hl-node
```

The initial run added `--record`. [records.json](records.json) stores
the hashes, masks, decoded bindings, frames and probe link addresses.
The source bodies are the unchanged [root](../RE-009-i3923-abci-root-digest/body.bin)
and [drop.bin](drop.bin).

## Evidence

ELF VAs, exclusive ends. Each row covers a complete .text FDE and
compiler STT_FUNC. Only the 4-byte object relocation fields are masked.

| Target | Raw equal | Outside relocations | Fields | LSDA |
| --- | ---: | ---: | ---: | ---: |
| 0x41c5140..0x41c540a | 666/714 | 662/662 | 13 | 28 B |
| 0x41c6ff0..0x41c70c1 | 189/209 | 189/189 | 5 | 16 B |

* The root error path clears the output and calls 0x41c6ff0 at
  0x41c52a4. The object PLT32 field at +0x165 with addend -4 names
  section 29 in the root object. The probe link resolves the rel32 from
  root 0x318e0 to 0x326b0. Both functions match outside relocations.
  The second same-name symbol at 0x334a0 contributes no credit.
* The destructor checks the low two bits, follows the tagged pointer
  for tag 1 and calls the dynamic destructor at 0x41c702e if present.
  The normal and unwind paths both handle zero-size payloads. Four
  allocator transfers reference slot 0x64df4a0 resolving to 0x635de30.
  The last call resumes unwinding via 0x63f0a50. The object with
  `-Cllvm-args=-inline-cold-callsite-threshold=60` emits deallocation
  in the cleanup block. Without it that block calls a separate Box drop.
* Both CIEs agree excluding their personality references, checked against
  slot resolution to 0x5cad7b0. Both FDEs agree on extent and CFI
  excluding the framing length, CIE distance, initial PC, LSDA reference
  and trailing zero padding. Both complete LSDA sections match directly.
* Changing each displacement by one bit survives the mask and fails
  the target operand check. Truncation and extension of either function
  and changes at destructor offsets 0, 0x40 and 0x8d fail comparison.
  Without the extra option the root still matches. Its linked call
  goes to a 173-byte body at 0x32730. The verifier rejects substituting
  the matching 209-byte body at 0x33520.

## Limits

This identifies one sufficient compilation setting. The original flags
are unknown. Three BLAKE3 helpers still qualify outside relocations.
The serializer callees 0x41444a0 and 0x41c6110 remain 1023 versus 638
and 1101 versus 1270 bytes respectively (source versus target).
The allocator implementation, dynamic vtable contents, transitive calls,
final ELF placement and runtime behavior are open. Both measured functions
already have windows. No new registrations or gate changes. Next test
whether the sequence writer can match while retaining this cleanup path.
