# RE-010 #3920 | Indexed membership before DEX user dispatch

Component dex-registry, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Assigned base 911c12cc9dc33dd7a87220a8399674183ac1c90d.

## Evidence

Previously singleton-membership left counts above one unresolved.
The linked VA traces in target.log cover +0x20d..+0x25a,
+0x42b..+0x487 and +0x4d5..+0x4dc (exclusive ends) in the FDEs
at 0x2c4d2f0, 0x55b8420 and 0x55b93f0. The request key at +0x58
is both RDX for 0x4717440 and copied to stack +0x150. RBX+0x98
and +0xa0 supply the first two arguments. RAX becomes RSI for
0x3ee6740. RDI points to RBX+0x78 and RDX to three stack words
(key pointer, RBX+0x68 contents, count from RBX+0x70).
TEST RAX,RAX and SETNE AL yield the byte saved at stack +0x1a8.
Both helper FDE hashes agree with the existing catalogue at those VAs.
The 363-byte hash and 316-byte find are already counted. No new window.

The full find FDE [0x3ee6740,0x3ee687c) compares 16 control bytes
to the high seven hash bits. TZCNT selects the lowest candidate lane.
The qword at control base minus 8*(masked slot + 1) must be below
count or execution reaches the indirect bounds call via 0x64df620.
IMUL by 152 selects a row. PCMPEQB on bytes 128..144 and 144..148
with MOVD zero extension, PAND and mask 0xffff require all 20 key
bytes. Remaining candidates precede the group test for 0xff.
The step grows by 16 on continuation. On equality R11W is still
nonzero and CMOVNE returns control base minus 8*slot. On exhaustion
R11W is zero. The interpretation as bucket ends is inferred.

## Implementation and comparison

Independent Rust in src/node115-dex-registry-user-switch/tests/probe.rs
takes the already computed hash and valid decoded table slices. The
static oracle uses decoded offsets, mask iteration and triangular group
positions against synthetic memory. Rust scans slices with an increasing
step. All 166 comparisons passed including collisions, wrapped lanes,
third and fourth groups, early termination and 160 key flips. The two
Cargo tests check the bounds panic and distinguish slot zero from miss.
27 caller and 10 helper mutations rejected by operand/branch checks
with the helper digest as a backstop. Two optimized Rust objects agree.
No new Rust-to-target byte comparison or masks. No captured execution.

## Reproduce

From root with Python 3.12, Capstone 5.0.7, pyelftools 0.33 and
rustc 1.95.0 on Linux x86-64. See check.sh for exact locked offline
Cargo and object builds, tests.log for output with checkout path shortened.

~~~sh
p=research/work-items/RE-007-i3916-dex-user-switch/indexed-membership
bash "$p/check.sh"
python3 -B "$p/replay.py" >work/i3920/replayed.log
cmp "$p/target.log" work/i3920/replayed.log
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Results and limitations

Valid power-of-two tables with mirrored controls and a terminating
empty group assumed. No table construction, malformed storage semantics,
allocator, panic diagnostics, unwind or hash implementation claim.
No gate requested. Next distinguish the saved flag's two downstream
branches after the three user selectors.
