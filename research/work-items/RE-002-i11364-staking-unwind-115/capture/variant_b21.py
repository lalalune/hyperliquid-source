"""Build variant for RE-008-node115-staking-identity-batch-21, applied only inside the scratch worktree.

The probe's Tracker::take stub stands for 0x3689390, which expire (0x3c35fe0) calls at +453. The stub only
calls black_box, so LLVM marks it nounwind and the call gets no call-site entry; #115 covers it (its first
call-site range starts at +434, the compiled one at +466). Giving the stub a panic path that never runs
makes the call may-unwind; the code of expire is unchanged (verify.py still compares 2893/2893).

  variant_b21.py apply | restore     (run at the worktree root)
"""
import subprocess
import sys
from pathlib import Path

PROBE = Path('research/work-items/RE-008-node115-staking-identity-batch-21/probe.rs')
OLD = '''            black_box((&mut *self, &id, n, Location::caller()));
            black_box(Took::None)'''
NEW = '''            black_box((&mut *self, &id, n, Location::caller()));
            if black_box(false) { panic!(); }
            black_box(Took::None)'''

if sys.argv[1] == 'apply':
    text = PROBE.read_text()
    if text.count(OLD) != 1:
        raise SystemExit('stub not found once')
    PROBE.write_text(text.replace(OLD, NEW))
else:
    subprocess.run(['git', 'checkout', '--', str(PROBE)], check=True)
