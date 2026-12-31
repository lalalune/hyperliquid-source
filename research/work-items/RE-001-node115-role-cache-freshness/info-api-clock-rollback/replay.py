"""Compare independent Rust admission with the existing #115 operand projection."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import relations

data = relations.verify.TARGET.read_bytes()
digest = hashlib.sha256(data).hexdigest()
if digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise ValueError(digest)
print(digest, flush=True)
operands = relations.evaluate(data)['native_operands']
print(operands, 'three operand controls passed', flush=True)
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / 'check'
    subprocess.run(['rustc', '--edition=2021', '-Adead_code', here / 'check.rs', '-o', exe], check=True)
    rows = subprocess.check_output([exe], text=True).splitlines()
errors = 0
for row in rows:
    day, sec, ns, count, decision, carried = row.split()
    d, s, n, c = map(int, (day, sec, ns, count))
    expected = relations.project(0, c, (d, s + operands['expiry_parameter'], n),
                                 (1, 3600, 5), d == 1, s // 3600 == 1, operands)
    print(row, 'projection', *expected, flush=True)
    errors += (decision, int(carried)) != expected
print('cases', len(rows), 'mismatches', errors, flush=True)
sys.exit(int(errors != 0 or len(set(rows)) != 36))
