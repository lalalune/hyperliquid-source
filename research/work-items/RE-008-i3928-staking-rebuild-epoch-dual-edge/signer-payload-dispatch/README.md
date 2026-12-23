# RE-008 #3928 signer iterator panic payload dispatch

Base 5621577a8cde46d796e04eec38afcf4d3fc8e8ab.
Staking, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT static replay. Upstream Rust sysroot objects retain their licenses.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, ar 2.42, Python 3.12.3,
pyelftools 0.33. From repository root with assertions enabled

```bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/replay.sh"
d=$p/signer-payload-dispatch
python3 -B "$d/check.py" >work/i3928/rechecked
cmp "$d/offline.log" work/i3928/rechecked
sha256sum -c "$d/MANIFEST.sha256"
```

Used --reuse-deps with the pinned signer-error-dispatch inputs. Both
ThinLTO archives at threshold 160 had SHA-256
7fe283517b74834dc7506410bdce52c37e5a0fd3e9b5dc97fbec2a4b47dbeea7.
Runtime logs: offline.log records ELF VAs, object bytes, relocations,
placed and original bytes and parsed FDEs. No captured execution.

Proof of change: signer-iterator-panic ended at slot 0x64ec5d8.
The same archive's std wrapper at 0x5c78380 calls 0x5c812d0.
The latter tests bit zero at offset eight of the referenced arguments.
Clear selects FormatStringPayload at 0x64c31c0 (32 bytes, alignment 8).
Set selects StaticStrPayload at 0x64c3188 (16 bytes, alignment 8).
Both paths call through 0x64ec640. Cleanup reaches _Unwind_Resume via
the PLT and JUMP_SLOT. The two 56-byte tables match raw and all nine
pointer fields pair R_X86_64_64 with target RELATIVE and a complete
function comparison. The shared drop symbol does not establish the
original source type.

Three of eleven bodies agree raw (680/753 bytes overall). All eleven
agree after placing signed PC-relative fields with -4 addends, no
masks. Each wrong destination (+1), byte flip and truncation fails.
Shared foundation dependencies only, no new staking registration or
gate. The archive uses prebuilt std. Hook, allocator and formatter
bodies, runtime reachability and whole-link identity remain open.
Next compare the three nested Write and Any tables and their targets.
