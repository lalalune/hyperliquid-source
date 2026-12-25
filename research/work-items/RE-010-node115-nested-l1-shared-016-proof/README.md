# RE-010 #3914 node #115 downstream NonceSet callers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9ec5f780ecdb112366fdb99e1096568d990782c7. Scope is l1-shared,
worker nested-l1-shared-016. All addresses are linked ELF VAs.

## Question and source boundary

Who consumes the two downstream MessagePack NonceSet decoder copies?
In `src/l1-shared/identity/nonce_set_downstream/Cargo.toml` the app installs
jemalloc and keeps a decode call alive. The user crate's Holder (u64 map
and list) forces downstream instantiation. Both are probes. The l1 crate
models the strict ordering check in the VecDeque conversion. The
[earlier comparison](../RE-010-node115-l1-shared-nonce-set-byte-matches/README.md)
uses its own harness. Its two target hashes bind the decoder labels here.
The child manifest's rebuild comment points at a packet absent at this base.
No inference of production Holder structure or exact child build identity.

## Observations

A focused E8/E9 displacement search in .text for the two decoder starts
returned the following direct calls and no direct tail jumps. Replay checks
the positive edges from entry using the actual .eh_frame records and
Capstone instruction boundaries. It does not enumerate indirect users.

| Caller FDE (exclusive end) | First call target | Second call site | Decoder |
|---|---|---|---|
| 0x1b27f60..0x1b28c7b | 0x1a03ff0 | 0x1b28465 | 0x2923c30 |
| 0x4bbfaa0..0x4bc07bb | 0x4981a70 | 0x4bbffa5 | 0x5b07c50 |

Offsets below apply to both entries. Follow the fresh marker path with
state byte +0x20 equal to 1, available input byte 0x92, and depth above 1.
The 0x90..0x9f arm extracts the low nibble into EBP. The first call gets a
descriptor pointing to rsp+0x130 with length 20. With first result byte 9
and count other than 1, the second call at +0x505 receives the same RSI
state restored through rsp+0x148, and RDI points at rsp+0xa0.
At +0x532 the caller checks the returned low tag byte.

* Zero takes the branch to +0x788. Assuming the first payload word passes
  the NEG overflow check and count equals 2, output has qword zero,
  20 first-field bytes at +8 and all 32 decoder payload bytes at +0x20.
  Four intervening bytes have no assigned meaning here.
* Nonzero falls through. Output has qword one and the 32 bytes from
  rsp+0xa8 at +8. The caller returns the output pointer on both paths.

## Inference and limits

This supports a two-element fixarray with a 20-byte first field and a
NonceSet second field, with error forwarding. The first field's semantic
type and enclosing production type remain open. Static provenance labels
the first buffer and decoder payload at call returns and tracks moves and
shifts through the selected branches. Branch outcomes are path assumptions,
not a feasibility proof or a model of either provider. No map path, cleanup,
other lengths, or whole-caller byte identity claimed. Coordinator candidates
are the two caller edges above. No new matched windows or gate credit.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7.
Run from root with the #115 FDE index present.

```sh
p=research/work-items/RE-010-node115-nested-l1-shared-016-proof
make doctor
make verify
python3 research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches/verify.py
python3 "$p/verify.py" >work/replay016
cmp work/replay016 "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: existing comparison replay passed 650/650 non-relocation
bytes and rejected six controls. New checks trace two paths per caller.
After authentication each caller copy is separately corrupted in memory
at the rel32 call displacement and at the final high payload store
(displacement 0x30 to 0x38). Each must fail its specific structural check.

Runtime logs: [offline verifier stdout](offline.txt). Static analysis only.
Doctor reports analysis ready and exact rebuild unavailable. No rebuild,
captured execution, normalization or full-suite claim.
