# RE-001 #11362 · Borrowed Alloy header field presence

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 88436c0fa99ac27ed2fa44de6da129fce4d1982e. EVM and shared serialization.
Only this folder. Static ELF VAs.

## Evidence

The two tail callers in borrowed-fixed32-dispatch had separate comparisons.
Historical owners attributed 0x233b840 to abci and 0x233b3d0 to
alloy_consensus as leads. Here one placement connects both to Header
and checks the count against the actual guarded calls.

* Header 0x22daf00 reads four byte tags at +0x27c, +0x29d, +0x2be and
  +0x2df. It subtracts the borrow from comparing the word at +0 to 1,
  adds the low dwords at +16, +32 and +48 and adds 16. For valid 0/1
  tags this yields 15 plus the number present. Serializer byte +11
  chooses map length 0x25e7670 when nonzero or array length 0x25e7940.
* Independently, the success path has 23 value calls after excluding
  five inline key writes. Eight skip branches each bypass one call.
  For all 256 tag vectors the remaining count agrees with EDX, including
  the 15/16 boundary. Inverting each skip separately gives 2,048 mismatches.
* Four direct FixedBytes calls cover parentHash, sha3Uncles, stateRoot
  and transactionsRoot. The required helper forwards receiptsRoot
  and mixHash unchanged. The optional helper receives withdrawalsRoot,
  parentBeaconBlockRoot, requestsHash and blockAccessListHash. Each
  caller tests byte [R8] for 1 and passes R8 unchanged. With a stable
  input and successful key write the second test at 0x233b3fe therefore
  passes, skipping the absent arm. 0x233b404 advances past the tag.
  This explains six to ten transfers to 0x298c640 per successful header.

## Comparison

Archived Rust extracts, no new build. Source folder, metadata and blob
hashes, bytes, all binding sites and full .eh_frame ranges in offline.log.

| Start | Raw bytes equal | Placed | Controller owner candidate |
|---|---:|---:|---|
| 0x22daf00 | 1051 | 1190/1190 | alloy_consensus Header |
| 0x233b840 | 80 | 86/86 | rmp_serde required field |
| 0x233b3d0 | 293 | 307/307 | rmp_serde optional field |

Zero raw-exact bodies, three placed with S-4-P for 49 PC32 or PLT32
fields, no masks. All 1,583 low-bit flips and 49 shifted bindings fail.
RE-011 uses stand-in key/hash functions. Its required-field owner is a
functional inference. RE-002 hex14 reports a different write_str extent.
The destination is resolved here without equating that source helper.
No single linked build, complete helper closure, invalid tag behavior,
new coverage or gate claimed. Next trace the slot field at 0x2339fb0.

## Reproduce

Repository root, Python 3.12 with Capstone and pyelftools. Static only.

    p=research/work-items/RE-001-node115-function-owners/header-fixed32-presence
    python3 -B "$p/replay.py" >work/header11362.log && cmp work/header11362.log "$p/offline.log"
