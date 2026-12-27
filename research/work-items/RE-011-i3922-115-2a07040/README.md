# RE-011 #3922 · evm-rpc · estimateGas override refusal layout

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static partial result.
[State overrides](../RE-012-i11361-state-overrides/README.md) identifies the
application call and replies. This packet distinguishes the two payload
starts inside the worker's shared return stores.

## Observations

ELF VAs. The digest-pinned .eh_frame_hdr row 35025 points to FDE
0x116941c (PC-relative signed start, four-byte extent), covering
[0x2a07040,0x2a098a7). .text file offsets equal VA minus 0x1000.
0x2a07066 saves RDI at rsp+0x18. Another return path at 0x2a0746f
copies six aligned 16-byte lanes to that destination, through +0x5f.

0x2a07349 calls 0x2a2ffe0 with RDI=rsp+0x6bb. Byte 2 there bypasses
this branch. Other values go to the low-bit test at 0x2a07789.

| Path | Staging at rsp | Output relative to saved RDI, inclusive |
|---|---|---|
| Odd | 20 bytes from +0x6bc to +0xe0 | 0x11 at 0, payload 1–20 |
| Even, AL zero after 0x2b7bd40 | 24 bytes from +0x590 to +0xe7 | 0x1e at 0, payload 8–31 |

Both enter 0x2a0782a. The vector store writes offsets 1–16. The
byte store at 0x2a07847 repeats offset 16 from the same +0xef byte
(source index 15 or 8). Subsequent stores cover 17–31. The odd path
does not establish origins for 21–31, nor the even path for 1–7.
The raw stores include those bytes. No zero value is assumed.

## Inference and limits

The 20 bytes fit the conflicting account address, the three words
fit a message descriptor. These names use the prior packet and
`src/hl-node/src/http_server/state_overrides.rs`. Word meanings,
ownership, exact Rust enum and full type size remain open. The 96-byte
aligned slot models the observed copy. The two Rust writers leave
unattributed bytes untouched. No helper, relocation, vtable, data,
whole-body or ELF identity credit, runtime claim or gate change.
Next trace how the consumer selects and drops the three-word case.

## Evidence

Run from repository root with Python 3.12.14, Capstone 5.0.7, GNU
objcopy 2.47.20260726 and rustc 1.95.0 (59807616e) on PATH, Linux
x86-64 standard library installed. Tested on macOS arm64. No Cargo,
linking or target execution. Temporary objects only.

```sh
p=research/work-items/RE-011-i3922-115-2a07040
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$p/replay.py" | diff -u "$p/offline.log" -
```

[Offline log](offline.log) includes original instructions and all
compiled sections. No previous full-worker comparison is assumed.
The baseline is a deliberate packed control compiled with
`--cfg packed_control`. Placing both payloads at +1 fails for the
message. Two independent optimized object builds agree on 21/21 and
25/25 attributed output byte origins including tags. Mutating each
tag or either endpoint fails equality. This compares symbolic stores,
with the saved pointer and source bases fixed as above, excluding
only untraced bytes. No machine-code equality or normalization masks.

The existing state-overrides verifier consumes 96-byte records, and
RE-011-i3922-api-error-drop identifies the buffer at +8. This check
adds the staging trace, byte origins and repeated store at offset 16.
