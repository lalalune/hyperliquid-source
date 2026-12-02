"""Compare the source entry point to a set-based SQLite projection of raw list records."""
import json
import random
import sqlite3
import subprocess
import tempfile
from pathlib import Path

randomizer = random.Random(115)
inputs = []
expected = []
records_total = 0
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE list(seq INTEGER PRIMARY KEY, key INTEGER, tag INTEGER, word TEXT)")
before_end = "seq < COALESCE((SELECT MIN(seq) FROM list WHERE tag=2), 100000)"
for i in range(240):
    period = [1, 1000, 1 << 32, (1 << 63) - 1][i % 4]
    previous = i % 7
    stamp = [0, -17, period * previous, period * (previous + 1), (1 << 63) - 1][i % 5]
    stamp = min(stamp, (1 << 63) - 1)
    n = i % 67
    aux = i % 3 != 0
    inputs.append(f"{period} {previous} {stamp} {int(aux)} {n}")
    db.execute("DELETE FROM list")
    for seq in range(n):
        key = randomizer.randrange(7)
        tag = randomizer.choice([0, 0, 0, 0, 1, 7, 91])
        if seq == i % 31 and i % 3 == 0:
            tag = 2
        word = randomizer.getrandbits(64)
        inputs.append(f"{key} {tag} {word}")
        db.execute("INSERT INTO list VALUES(?, ?, ?, ?)", (seq, key, tag, f"{word:016x}"))
    records_total += n
    bucket = max(0, stamp) // period
    expected.append(f"B {max(previous, bucket)}")
    if bucket > previous:
        query = f"SELECT key, word FROM list WHERE tag=0 AND {before_end} ORDER BY key, seq"
        expected.extend(f"S {key} {word}" for key, word in db.execute(query))
        if aux:
            query = f"""SELECT key, word FROM (
                SELECT key, word, ROW_NUMBER() OVER(PARTITION BY key ORDER BY seq DESC) AS rank
                FROM list WHERE tag NOT IN (0,2) AND {before_end}
                ) WHERE rank=1 ORDER BY key"""
            expected.extend(f"A {key} {word}" for key, word in db.execute(query))
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    path = json.dumps(str(Path("src/node115-funding-read-reset").resolve()))
    (root / "Cargo.toml").write_text(
        '[package]\nname="sample-probe"\nversion="0.1.0"\nedition="2024"\n'
        '[[bin]]\nname="probe"\npath="probe.rs"\n[dependencies]\n'
        + 'node115-funding-read-reset = { path = ' + path + ' }\n'
    )
    (root / "probe.rs").write_bytes(Path(__file__).with_name("probe.rs").read_bytes())
    actual = subprocess.run(["cargo", "run", "--offline", "--quiet", "--manifest-path", str(root / "Cargo.toml")],
                            input="\n".join(inputs) + "\n", capture_output=True, text=True, check=True)
    assert actual.stdout.splitlines() == expected
print(f"{records_total} source records across 240 cases matched the independent SQLite projection")
