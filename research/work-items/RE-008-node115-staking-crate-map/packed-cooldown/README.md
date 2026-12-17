# RE-008 #3928 | Does packed date addition match the staking deadline wrapper?

Staking, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 536c682db4e0302ca61a4ac26ace10508557472b plus this packet.
Independent MIT Rust deadline.rs uses the existing staking profile_duration
and licensed vendored Chrono 0.4.38 (MIT or Apache-2.0, see
src/node115-base/vendor/chrono-0.4.38/LICENSE.txt) with num-traits 0.2.19.

## Reproduce

From repository root with rustc 1.95.0 and GNU binutils 2.42 run

    d=research/work-items/RE-008-node115-staking-crate-map/packed-cooldown
    bash "$d/replay.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Static target analysis and local reconstructed Rust test only. Direct rustc
flags, temporary files under work/, no Cargo graph change. offline.log
records raw target and object output, FDEs, RELATIVE edges, input hashes
and test results. The previous exploratory form loading the start after
conversion emitted 164 bytes. Copying it first with the stock dependency
still emitted 160 bytes and called checked_add_signed. Only in the scratch
copy, request inline(always) on NaiveDateTime and NaiveDate checked_add_signed.
No arithmetic changes. The staking helper is extracted with public visibility
and a Duration import. Two builds of Chrono and the wrapper give identical
wrapper objects. The linked test exercises leap preservation, midnight,
manual unjail, NaN and maximum fallback.

## Evidence and registration proposal

0x3c3ce4d, 0x3c3eb71 and 0x3c3ebe4 all call via 0x64e7e88. One complete
ELF VA FDE [0x3d66200,0x3d6631e) and one complete deadline FUNC, 286 bytes.
RSI supplies the packed 12-byte date and XMM0 seconds. Wide nanoseconds
are capped before division. Failure selects the maximum via 0x3d662ff.
The 12 compiler constant bytes equal 0x4679d0. RDI receives the result.

candidate.json carries unmodified compiler hex and relocation offsets
0x1b, 0x76, 0xe1 (GOTPCREL) and 0x102 (PC32). Resolve each with S-4-P
in scratch memory. All three GOT slots have matching RELATIVE records.
The three referenced rlib sections equal the existing registered compiler
body hashes for profile_duration, overflowing_add_signed and add_days.
No masks. Raw 270/286 bytes, 0/1 raw bodies, 1/1 resolved, 0 unmatched.
Entry, each displacement and return mutations fail equality.

Propose only this wrapper as an independently authored shared time helper
used by staking. No duplicate dependency credit. This comparison does
not prove exclusive ownership, original inlining flags, transitive helper
closure, production CE-day layout, whole callers or a full gate. Next trace
the time lookup and update around 0x3c3cdec for manual unjail.
