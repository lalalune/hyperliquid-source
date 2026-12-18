# RE-008 #3928 CStaking sequence readers and validator set cleanup

Staking. Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. Source base 6b6b0126a8 plus the
[EpochState comparator](../RE-008-staking-epoch-bytes/).

## Evidence

The [state decoder comparison](../RE-008-alt-state-type-decoders/) left
two 6,200-byte CStaking sequence bodies open at 6,192 compiled bytes.
Can a change to the retained set iterator reproduce both while keeping
the same derived record?

| Reader FDE | E8 site | Visitor [start,end) | FDE record | Equal raw |
|---|---|---|---|---|
| 0x19123b0..0x1914762 | 0x19129fe | 0x1830030..0x1831868 | 0x108779c | 5729/6200 |
| 0x31db850..0x31ddc02 | 0x31dbe9e | 0x2fb5e50..0x2fb7688 | 0x11c3828 | 5727/6200 |

Both callers pass through the MessagePack reader to a visitor specialized
on copied bytes. The descriptors 0x641ed30 and 0x6464340 reference
`struct CStaking with 26 elements` at 0x458340. The table gives offsets
of the four-byte operands within each body.

| Offset | First destination | Second destination | Compiled operation |
|---|---|---|---|
| +427 | 0x2649840 | 0x3805570 | validator set visit_u8 |
| +624 | 0x264e9e0 | 0x380e2e0 | user set visit_u8 |
| +1127 | 0x2447f90 | 0x39094e0 | validator set IntoIter::dying_next |
| +1151 | 0x187cee0 | 0x3004950 | drop stakes epoch tracker |
| +1495 | 0x24726c0 | 0x392ea10 | user tree drop |
| +2274 | 0x64e2778 | 0x64e2778 | indirect jail_votes default to 0x3c3a010 |
| +4486 | 0x459ac0 | 0x459ac0 | 86,400.0 seconds |
| +4675 | 0x4599f8 | 0x4599f8 | 864,000.0 seconds |

Retaining walk_set specialized for CValidator instead of User puts the
iterator call in the cleanup loop for the earlier set. The unmodified
control has a validator tree destructor call at +0x3f5 and different
stack slots. This isolates a code generation dependency. The decoder
source still contains the same required and defaulted fields. Actual
names and inner types remain inferences. Later arms may be unreachable
for a particular byte input. This gives no general wire acceptance or
runtime behavior result.

## Reproduce

Linux x86-64, rustc 1.95.0, pyelftools 0.33 and Capstone 5.0.7.
From the repository root use three fresh work subdirectories.
build.sh stages the existing state harness and lockfile unchanged apart
from one walk_set instantiation and the four-job limit. The modified
l/src/lib.rs SHA-256 is
`28db3154e652f105962c20cdc3e74651517d1e6f5679589aa1349a5190a80420`.
Offline full-feature release build, opt-level 3, overflow checks,
ThinLTO, symbol mangling v0, saved objects, no final link or execution.

~~~sh
p=research/work-items/RE-008-staking-cstaking-bytes
bash "$p/build.sh" cs-a
bash "$p/build.sh" cs-b
bash "$p/build.sh" cs-c control
python3 -B "$p/verify.py" work/cs-a/objects work/cs-b/objects work/cs-c/objects >work/cs.log
cmp "$p/offline.log" work/cs.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1830030 --stop-address=0x1831868 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2fb5e50 --stop-address=0x2fb7688 artifacts/node/115/hl-node
~~~

## Comparison and limits

Two clean builds agree. Among five equal-size FDEs only these two match
outside all 43 PC32, 80 PLT32 and ten GOTPCREL fields, each four bytes
with addend -4. All 5,668 unmasked bytes agree per copy. Placement
uses observed destinations minus four minus field VA and reproduces
both complete bodies. This is a consistency check against the linked
layout. Substituting the other set edge passes masking but fails
placement. Omitted masks, truncation, one-byte shifts and single-bit
corruptions of placed code are rejected. census.json records both
targets, field maps, helper comparisons and control bytes. bodies.bin
holds the unlinked code once. Regenerate with --write, then run
`python3 -B "$p/register.py"` and `make catalogue`. Register only
0x1830030. No extra credit for 0x2fb5e50 or any helper.

The 63 CFI bytes, 376 LSDA bytes and CIE after personality placement
agree for both. Expected::fmt, vtable layout, both duration literals
and the diagnostic agree. The checked-add Location matches the source
suffix and line 1096 column 17 only. Of 44 distinct compared helpers,
37 and 32 respectively agree outside their fields. Both iterator steps
differ despite equal 938-byte lengths, as does the 151-byte jail_votes
default. The second copy also differs on several map drops. Recursive
placement, external calls and component identity are open. No gate
change. Next isolate the CStaking drop at 0x18a2700, now 1,213 bytes
against 1,236.
