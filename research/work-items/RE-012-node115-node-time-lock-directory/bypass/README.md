# RE-012 #3927 · Which other errors reach the two time-lock reports?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0466627e147a483192af13379c3ecbb0795637a1. ELF virtual addresses.
The [caller comparison](../caller/README.md) covered empty and parse
failures. This packet follows the two branches bypassing those conversions.
The reports have different concrete destructors depending on the source
of the error.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, Rust
1.95.0 (59807616e, LLVM 22.1.2). From repository root use fresh
directories and cached dependencies. No probe or captured execution.

```sh
set -eu
q=research/work-items/RE-012-node115-node-time-lock-directory/bypass
for d in work/f73A work/f73B; do bash "$q/build.sh" "$d"; done
for opt in '' -O; do
    python3 -B $opt "$q/bypass.py" work/f73A work/f73B >work/bypass-check73
    cmp "$q/offline.log" work/bypass-check73
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

[build.sh](build.sh) uses the MIT directory probe and [roots.rs](roots.rs)
with vendored anyhow 1.0.86. Cargo.lock SHA-256
`6a374deeb295391c0edaeb01a2b2826744fa5068bb8796a36d45f9dbab762811`.
Release ThinLTO, overflow checks, save-temps, 12 base codegen units.
The retained functions model the [listing](../../RE-009-node115-checkpoint-listing/README.md)
and [read](../../RE-009-node115-abci-line-count-watch/README.md) operations.
The [checkpoint study](../../RE-009-node115-checkpoint-scan-errors/listing-error-drop/README.md)
identified the I/O drop via another wrapper and used a borrowed error
to retain the pointer ABI.

## Evidence

[bypass.py](bypass.py) replays the caller FDE and LSDA and follows the
failure branches in #115. [records.json](records.json) retains caller
observations, both unequal wrappers, complete code bytes, method tables,
relocation symbols, destinations, LSDA bytes and decoded unwind rules.
[offline.log](offline.log) gives raw counts and record digest.

| Caller site | Slot and wrapper | Conversion | Table | First slot |
| --- | --- | --- | --- | --- |
| 0x5a69f8e | 0x64e09d0 → 0x15021d0 | 0x14cc980 | 0x63fa3a8 | 0x14cb850 |
| 0x5a6a1f1 | 0x64e09d8 → 0x1502320 | 0x1502420 | 0x63fa198 | 0x14cb790 |

* Enumeration opener tag 2 reaches 0x150228b. The conversion calls
  0x14cc070, which installs the I/O table in a 64-byte object. The
  wrapper returns tag 1 and the pointer at +8. R12 takes that pointer
  from RSP+32. R13 receives the high-bit sentinel. The comparison at
  0x5a69fd5 leads to 0x5a6a0d0, skipping the move from R15 used for
  an empty scan. The normal 0x5a6a17b and exceptional 0x5a6a5a2 calls
  therefore select the I/O destructor on this path. Both releases of
  the payload at object+56 call 0x14c4d00 by address. The constructor
  cleanup at 0x14c5540 uses the same helper, including a tail jump.
* Read failure takes the overflowing negation branch at 0x1502355.
  The closure reads the descriptor at 0x431545. The aligned argument
  pointer selects the owned String branch of 0x150d950 as in the
  [directory build](../drop/README.md). The original I/O error is
  released through 0x150c590. The wrapper returns the high-bit sentinel
  and pointer at +8. R13 takes the pointer from RSP+120. The jump at
  0x5a6a20e enters 0x5a6a31d after the move from R12 used on parse
  failure. Both 0x5a6a3e0 and 0x5a6a5b7 select the owned String
  destructor, releasing the message separately from the 80-byte object.

This assumes intact objects and successful error construction. It does
not assert which failures occur at runtime.

## Implementation and limitations

Within this build pair the two wrapper extents are **unmatched**.
Enumeration gives 197 versus 203 bytes and reading gives 259 versus
252. The call displacement offsets are 182 versus 188 and 206 versus
199 respectively. Both relations are verified independently in the
native and object code. Prior matching wrapper builds remain separate.

Thirteen callee STT_FUNC sections match complete unique FDEs after
placement, none raw-equal. Of 1,508 bytes, 1,261 agree raw and all
1,248 outside the 65 four-byte PC32, GOTPCREL and PLT32 fields agree.
The displacement is observed destination minus field VA minus four.
No additional masks. 0x14c4d00 and 0x150c590 each span 209 bytes and
their unplaced bodies agree. Distinct promoted names, incoming calls
and placed operands distinguish them. Controls redirect those calls,
swap first slots, shift each destination, flip a bit at every position
and check both length boundaries. Decoded CFI and exception data agree
for the 13 equal-extent pairs. No accumulation with prior packets,
registration or gate credit.

Other dispatch methods, dynamic payloads, the allocator, complete
wrappers in this build and the alerter body remain open. Next isolate
the collector stack layout and the read wrapper's extra length test.
