# RE-012 #3927 | Which calls can reach the time-lock collector cleanup?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision f5036eb086, including the [collector builds](../README.md).
All addresses are ELF VAs. Offsets are relative to the containing function.
This extends the prior comparison through the exception table and the two
path calls. The earlier [static proof](../../RE-001-node115-time-lock-files/PROOF.md)
describes the cleanup instructions. Here the exception ranges establish which
calls select them. Static only, with no captured or probe execution.

## Reproduce

Use the parent's Linux x86-64 environment, pinned rustc 1.95.0 (59807616e),
LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
First run the parent's exact commands through compare.py from repository
root. Use the same clean28A/B inputs to vary just the final ThinLTO option.
No changes to the locked graph or to either Rust source.

```sh
q=research/work-items/RE-012-node115-time-lock-format
mkdir work/limited29
cp "$q/inspect.rs" work/limited29/
sed 's/-C linker=true/-C llvm-args=-tail-dup-placement-threshold=1 -C linker=true/' \
    "$q/build.sh" >work/limited29/build.sh
bash work/limited29/build.sh work/clean28A work/pad29A inspect
bash work/limited29/build.sh work/clean28B work/pad29B inspect
python3 -B "$q/unwind/trace.py" work/lt28a work/lt28repeat work/lt28ia work/lt28irepeat work/pad29A work/pad29B
bash "$q/unwind/build.sh" work/ww29 work/clean28A work/clean28B
python3 -B "$q/unwind/warning.py" work/ww29
(cd "$q/unwind" && sha256sum -c MANIFEST.sha256)
```

[trace.py](trace.py) requires identical exports from each pair of builds.
[records.json](records.json) holds the call offsets, return offsets, operands,
landing pads, raw frame records, decoded rules, exception bytes, helper bodies
and negative build. The previous four objects and target are checked against
the parent's pinned evidence.json. Append --write to regenerate the records.
[offline.log](offline.log) gives the replay and SHA-256.

## Evidence

The collector FDE covers 0x5961a30..0x5961e32. Its signed displacement at
FDE+17 resolves to 0x3db0dc. The language-specific data area (LSDA) starts
ff ff 01 0d. The 13-byte ULEB128 call-site table has two rows, both with
action zero. The first selects cleanup +0x3d8 for [+0xd2,+0x2d8). The second
has no local handler for [+0x2d8,+0x402). Three zeros follow. Inspect every
call instruction with return PC minus one and require its entire encoding to
fit the same interval.

| Protected call | Slot | Resolution |
| --- | --- | --- |
| +0xdf | 0x64e0938 | 0x5cab560, Components::next_back |
| +0x104 | 0x64dfca8 | 0x16815e0, UTF-8 conversion |
| +0x12b | 0x64df9f8 | bcmp GLOB_DAT |
| +0x14a | 0x64df4a0 | 0x635de30, allocator release |
| +0x2d2 | 0x64e0b18 | 0x150b310, warning candidate |

The last return address is exactly +0x2d8. All six subsequent static calls,
including the one through rbx, have no local pad. Coverage in a call-site
range does not imply the callee can actually throw. At 0x5961e08 the
handler saves the exception in rbx and tests [rsp+16]. Zero skips the
current string's release. Both paths pass r14 to 0x594f460 and resume via
0x63f0a50. Its PLT jump reads 0x64ee178, a JUMP_SLOT for _Unwind_Resume.

| Candidate | Full size | Cleanup offset | Cleanup size | End of first LSDA interval |
| --- | ---: | ---: | ---: | ---: |
| Target | 1026 | 0x3d8 | 42 | 0x2d8 |
| if let | 1005 | 0x3c3 | 42 | 0x2c1 |
| inspect_err | 1043 | 0x3e8 | 43 | 0x2e8 |
| inspect_err with limited tail duplication | 1027 | 0x3d8 | 43 | 0x2d8 |

The if-let landing pad agrees at 30/30 bytes outside the three four-byte
RELA fields. Placing the sdallocx GOT reference, iterator drop and resume
calls at pad offsets 22, 30 and 38 gives 42/42. Each field gets destination
minus field VA minus four. The range is derived from LSDA through the FDE
end in each image. It is an interior comparison only. Both inspect_err
variants pass the iterator from [rsp] instead of r14. All three builds have
the same 16 decoded CFI states. The first eight PCs agree and the remaining
eight shift by the landing-pad delta. The limited build agrees at every
rule PC, with only the final interval one byte longer in the LSDA. Controls
reject a bit change at every table and if-let pad byte, three misdirected
operands and both longer pads.

## Warning block ending at the protected boundary

The five direct jumps from +0x16a, +0x173, +0x17d, +0x216 and +0x338
target +0x21a. No jump lands inside the remaining straight-line block.
From 0x5961c4a through the end of the warning call at 0x5961d08 (exclusive),
the instructions store the parse error and prepare the diagnostic. The
earlier inspect_err model gets 16 non-operand bytes wrong in this interval.
It writes the six zero bytes before the null first word. The target stores
the null word first, then clears +20..21 and +16..19. Bytes +8..15 remain
unspecified. The warning argument is an indirect 24-byte candidate.

[fields.rs](fields.rs) tests six separate bool fields and derived Default,
following the argument hypothesis in the MIT
[frame-reader probe](../../RE-012-node115-rpc-frame-read-poll-partial/critical/src/lib.rs).
[build.sh](build.sh) also generates separate u8 fields and an array of six
bool values. All use the parent build command. [warning.py](warning.py)
checks each branch target and the actual LSDA endpoint. The two scalar
variants have identical full 1043-byte object bodies. At +0x22a..+0x2e8,
162/162 bytes agree outside six PC32 and one GOTPCREL fields. The same
placement rule gives 190/190. Recheck the three formatter bodies against
the prior probe, both templates against the image and the report slot
against 0x150b310. The array variant has a 191-byte block ending at
+0x2e9 despite the same full object size. Reject that length, the original
store order and one-bit changes at all 190 positions and seven shifted
destinations in each positive variant. [warning.json](warning.json) and
[warning.log](warning.log) record the results. Use --write to regenerate.

This establishes a compatible store sequence. Neither the field types
nor the source field names are unique. Placing the Location reference at
0x64b6800 resolves the code operand only. The probe metadata names
probe/visor_time_lock.rs at 20:17, while the target names
node/src/visor_time_lock.rs at 233:36. The reporting function body remains
opaque. The 190-byte and 42-byte results come from different builds and
cannot be combined into a single match.

## Same-build helper checks and limits

[paths.py](paths.py) follows the two parent relocation symbols in the actual
core and std objects. Every target below has one overlapping FDE with the
same endpoints and no LSDA. All decoded helper CFI rule offsets and states agree in each equal-sized build. Each positive source is a full STT_FUNC in its own section.

| VA | Function | Outside RELA | Placed | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5cab560 | Components::next_back | 965 | 1041 | 19 |
| 0x5c8e790 | parse_next_component_back | 275 | 291 | 4 |
| 0x16815e0 | from_utf8 | 499 | 503 | 1 |

Both default variants reproduce all three using only four-byte PC32,
PLT32 and GOTPCREL fields with addend -4. Reject each destination shifted
by one. Six next_back calls name the same parser. The comparison checks
six distinct path.rs Locations including their path data, the unreachable
message, the 256-byte width table at 0x46ebe7 and the panic and slice
failure slots. The parent uses the shared-reference from_utf8 symbol. The
existing core registration uses from_utf8_mut. These are compatible code
candidates at the same address. No unique symbol or new window is claimed.

The limited build keeps the parser and UTF-8 function but reduces next_back
to 994 bytes with 14 fields. Choosing that option for the collector alone
would lose the simultaneous helper result. There is no whole-collector
match, and no helper is counted twice. The warning ABI, exact source of
the UTF-8 branch shape, transitive panic paths, ELF layout and
component identity remain open. Next test whether changing the upstream
file_name compilation can preserve the two path helpers while recovering
the single suffix subtraction. No acceptance gate change.
