"""Independently select whole surviving rows with SQLite window functions."""
from itertools import product
from pathlib import Path
import json
import random
import sqlite3
import subprocess
import tempfile

rng = random.Random(115)
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE rows (pos INTEGER PRIMARY KEY, key BLOB, a BLOB, b BLOB, c BLOB)")
batch, expected = [], []
def case(keys, mode):
    rows = [[key, pos, rng.getrandbits(64), rng.getrandbits(64)] for pos, key in enumerate(keys)]
    db.execute("DELETE FROM rows")
    db.executemany("INSERT INTO rows VALUES (?,?,?,?,?)", [
        (pos, *(word.to_bytes(8, "big") for word in row)) for pos, row in enumerate(rows)])
    kept = list(db.execute(
        "SELECT key,a,b,c FROM (SELECT *, row_number() OVER(PARTITION BY key ORDER BY pos DESC) AS n FROM rows) "
        "WHERE n=1 ORDER BY key"))
    tag = "tree" if len(kept) > 64 else "flat"
    expected.append(" ".join([tag, *(str(int.from_bytes(w,"big")) for row in kept for w in row)]))
    batch.append(mode + "|" + " ".join(str(word) for row in rows for word in row))

keys = (0, 2**63, 2**64 - 1)
for length in range(7):
    for seq in product(keys, repeat=length):
        case(seq, "small")
for _ in range(110):
    case([rng.choice([0,1,2,2**63,2**64-1]) for _ in range(rng.randrange(7,21))], "small")
for n in [0, 1, 2, 20, 21, 63, 64, 65, 66, 129]:
    for repeat in [1,2,4]:
        case([key for key in range(n) for _ in range(repeat)], "ordered")
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    dep = json.dumps(str(Path("src/node115-notional-collector").resolve()))
    (root/"Cargo.toml").write_text('[package]\nname="observe-notional"\nversion="0.1.0"\nedition="2024"\n'
                                  '[[bin]]\nname="observe"\npath="observe.rs"\n[dependencies]\n'
                                  'node115-notional-collector={path='+dep+'}\n', encoding="utf-8")
    (root/"observe.rs").write_bytes(Path(__file__).with_name("observe.rs").read_bytes())
    run=subprocess.run(["cargo","run","--quiet","--offline","--manifest-path",str(root/"Cargo.toml")],
                       input="\n".join(batch), capture_output=True, text=True, check=True)
actual=run.stdout.splitlines()
assert len(actual)==len(expected)
for i,(seen,wanted) in enumerate(zip(actual,expected)):
    assert seen==wanted, (i,seen,wanted)
print(f"{len(expected)} notional survivor and route comparisons matched SQLite")
