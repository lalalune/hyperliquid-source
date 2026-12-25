# RE-008 #3928 Validator drop exception routing

Staking, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 9bf374e5358a7d6dc1dfa211e89f0e2ba4d0ab54. MIT static replay.

## Evidence

Change types: non-ui

Proof of change: validator-drop-flow left the cleanup blocks outside
its normal entry walks. The two-CGU writer's tree and snapshot exception
tables now connect five calls to those blocks. All addresses below are
ELF VAs. Raw calls, landing instructions and eight call-site ranges are
in offline.log. Capstone operand strings use function-relative PCs.

| Function | Protected call | Landing | Observed action |
|---|---|---|---|
| 0x3934c80 | 0x393509f | 0x39350a7 | ud2 |
| 0x38f6d60 | 0x38f71bd | 0x38f722b | save exception and clean remaining slice |
| 0x38f6d60 | 0x38f71c8 | 0x38f7226 | save exception and skip slice |
| 0x38f6d60 | 0x38f721e | 0x38f725b | ud2 |
| 0x38f6d60 | 0x38f7234 | 0x38f7255 | indirect panic call |

Slice roles follow the sibling placement of all three E8 calls at
0x452bde0. The two traps follow calls through the unwrap slot.
The panic slot is 0x64df4c0. Names and runtime effects remain inferences.

Test results: two identical replays. Ordinary placement leaves both FDEs
different. Their extents and DW_CFA_advance_loc2 operands account for the
residual. The epilogue CFA changes move from +996 to +1012 and +1135 to
+1151. Re-encoding these two fields after placement predicts 84 and 108
bytes respectively. Shifting the LSDA range endpoints and nonzero landing
offsets predicts 16 and 48 bytes at 0x2d52dc and 0x2d26ac. The shared
32-byte CIE at 0x103d604 matches after personality placement alone.
Every single-byte low-bit flip and truncation fails equality.

Runtime logs: offline.log retains object, predicted and target records.
No masks. The 16-byte delta comes from comparing complete FDE code
extents. Only final suffixes at Rust +992 and +1072 support this simple
translation. Earlier branches into the main loop still change relative
displacements. The replay checks suffix equality after placement and
requires every translated nonzero PC to fall within those suffixes.
These are layout-adjusted comparisons. Neither shorter function becomes
a byte match. No additional registration, gate or linked-image claim.

## Reproduce

Repository root, Python 3.12.3, pyelftools 0.33, capstone 5.0.7 and
rustc 1.95.0. The sibling flow replay rebuilds the paired writer with
the flags and hashes in delegation-snapshot/offline.log. Only synthetic
Rust runs. No captured execution.

~~~bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/prepare.sh"
d=$p/validator-drop-unwind
python3 -B "$d/check.py" >work/i3928/uw25
cmp "$d/offline.log" work/i3928/uw25
sha256sum -c "$d/MANIFEST.sha256"
~~~

Next isolate the compiler context that splits the shared depth-zero
path in the paired writer while retaining its three iterator matches.
