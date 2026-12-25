# RE-007 #3916 | #115 clearinghouse time source at two user-set transfers

Worker new23-child-risk-061, risk interface to dex-registry. Tested tree based on
`7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. Linux x86-64
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. It adds a static argument verifier, raw offline log,
this report and relative manifest. No new implementation window or gate.

## Observations

[Parent](../RE-007-i3916-risk-user-time-touch/README.md) lists three xrefs
and describes the owner at 0x2bf6c92. The new result traces the other two
from entry RSI (S) and RDX (i) to the record write. In the byte catalogue
neither call site falls in a registered window or extent mismatch. The
500-byte callee is registered under risk. RE-001 owners.tsv.gz labels both
callers dex-registry by inlined locations, a lead. The seed list is empty.

| Caller FDE (ELF VA, exclusive end) | touch call | S offsets for pointer / length | Set stack slot | Two R9 references passed to |
|---|---|---|---|---|
| 54cfa90..54d57a4 | 54d3ad2 | 1338 / 1340 | 470 | 54db9a0 |
| 54d57b0..54db474 | 54d9797 | 7c8 / 7d0 | 460 | 54dc210 |

All offsets above are hex. Both save i times 0x510 at rsp+0x48.
At 0x54d031b and 0x54d603c they form S+0x60 and spill the **pointer**
at rsp+0x508. Two conditional edges enter each drain loop. Only after
0x51e2f00 returns a zero first output word (64 bits) do they read through
that pointer, copying the high four then low eight bytes to rsp+0x570.
Thus the call uses a late read of S[0x60..0x6c), even though entry also
loads words there. No equality of early and late values is assumed.

The unsigned jae rejects i >= length. Both failure arms load the unwrap
message and the same Location at 0x648b9a8 (RELATIVE to 0x434c18,
l1/src/dex_registry/clearinghouses.rs line 17 column 33), call through
0x64df6a0 and jump to ud2 on fallthrough. This anchors the lookup to
clearinghouses independently of the ownership labels. On success they
load the vector pointer, call 0x44e0810 with a temporary containing 0x156,
and add the saved product. RDI receives that sum. RSI addresses the
24-byte set copy (16+8), RDX the 12-byte snapshot. Both indirect calls
resolve via 0x64e7a00 to 0x447ebf0. There the per-key path calls
0x4717ed0 and writes the snapshot at returned pointer +0x68..+0x74.
The owner map at owner+0x60 and clock at S+0x60 have different bases.

**Inference and limits.** The existing Rust model interprets the inputs
as user keys and a time. Neither the actual time type, units, enclosing
state types nor the effect of the two R9 recipients is established here.
The verifier reads actual CIE/FDE headers at indexed VAs, decodes both
whole caller ranges and walks reaching definitions over normal direct
edges with SysV preserved registers and explicit constant rsp spills.
It assumes valid frames and no hidden alias writes to live spills or
temporaries. Calls have fallthrough, exceptional control flow and LSDA
semantics are excluded. No runtime reachability or helper equivalence claim.
Coordinator candidates are the two call/argument bindings above only.

## Child build and comparison

The existing bin/Cargo.toml package recon depends on user_time_l1 by path.
In the release build the anchor is inlined. The first RIP load in recon::main
resolves to Holder::touch through R_X86_64_RELATIVE. Two more retain
other_entry and other_get. These are harness address references, with no
production attribution for main. The log includes main, the rlib touch
section and its linked bytes in hex, eight actual ELF relocation records
and both sets of destinations. Type 4 is PLT32 and type 9 is GOTPCREL
(the last destination is a slot). Both object and linked raw comparisons
give 30 differences in 500. Excluding exactly the eight four-byte fields
gives 0 differences in 468. Linked direct Rust helper destinations are
checked against local symbols. Unwind/cleanup binding, helper bodies,
global placement and whole-ELF equivalence remain open.

## Evidence

- Change types: non-ui
- Test results: Linux x86_64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU ar 2.42, rustc +1.95.0. Two fresh offline builds per replay under work/ with matching binaries and relocation evidence. Three corrupt controls rejected (decoded touch addend, Location line bytes, filename addend). No machine code edits or captured execution.
- Proof of change: replay below from repository root. Uses existing workspace lock, vendor patches and release profile. Temporary build directories are removed.
- Runtime logs: [offline.log](offline.log) records the static replay. On initial 989d665b6bf56d0d1cff0bdaa12b744fb720b766 make doctor passed and make verify failed with "Packet file digest mismatch: src/node115-frame-stream/src/lib.rs". On ad6844e07f make doctor passed and make verify was terminated at tools/verify_packets.py by the 120 s shell deadline. Full suite and PR checks left to integration under offline restrictions.

```sh
p=research/work-items/RE-007-node115-new23-child-risk-061-proof
python3 "$p/verify.py" >work/replay061.log
cmp "$p/offline.log" work/replay061.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Internal build command with a fresh CARGO_TARGET_DIR each time

```sh
cargo +1.95.0 build --quiet --offline --locked --release -j2 --manifest-path src/node115-risk-user-time-touch/bin/Cargo.toml
```
