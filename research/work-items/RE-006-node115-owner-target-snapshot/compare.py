"""Compare the admitted resting-order projection with a separate SQLite ledger."""
import json
import random
import sqlite3
import subprocess
import tempfile
from pathlib import Path

rng = random.Random(115)
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE resting (oid BLOB PRIMARY KEY, owner INTEGER)")
events, expected = [], []
def apply(kind, owner, key=None):
    args = [kind, str(owner)]
    removed = []
    if key is not None:
        args.append(str(int.from_bytes(key, "big")))
    if kind == "add":
        db.execute("INSERT INTO resting VALUES (?, ?)", (key, owner))
    elif kind == "drop":
        db.execute("DELETE FROM resting WHERE oid=? AND owner=?", (key, owner))
    else:
        removed = [str(int.from_bytes(r[0], "big")) for r in
                   db.execute("SELECT oid FROM resting WHERE owner=? ORDER BY oid", (owner,))]
        db.execute("DELETE FROM resting WHERE owner=?", (owner,))
    count = db.execute("SELECT count(*) FROM resting WHERE owner=?", (owner,)).fetchone()[0]
    total = db.execute("SELECT count(*) FROM resting").fetchone()[0]
    events.append(" ".join(args))
    expected.append(" ".join([*removed, "|", str(count), str(total)]))

for seq in range(1600):
    owner = rng.randrange(11)
    pick = rng.randrange(10)
    if pick < 6:
        apply("add", owner, rng.getrandbits(64).to_bytes(8, "big"))
    elif pick < 8:
        row = db.execute("SELECT oid FROM resting WHERE owner=? ORDER BY oid LIMIT 1", (owner,)).fetchone()
        if row:
            apply("drop", owner, row[0])
        else:
            apply("visit", owner)
    else:
        apply("visit", owner)
for owner in range(11):
    apply("visit", owner)
assert expected[-1].endswith("| 0 0")
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    manifest = ['[package]', 'name="observe-book-owner"', 'version="0.1.0"', 'edition="2024"',
                '[[bin]]', 'name="observe"', 'path="observe.rs"', '[dependencies]']
    for name in ["node115-orderbook", "node115-assets"]:
        path = json.dumps(str(Path("src", name).resolve()))
        manifest.append(name + "={path=" + path + "}")
    (root / "Cargo.toml").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    (root / "observe.rs").write_bytes(Path(__file__).with_name("observe.rs").read_bytes())
    actual = subprocess.run(["cargo", "run", "--quiet", "--offline", "--manifest-path", str(root / "Cargo.toml")],
                            input="\n".join(events), capture_output=True, text=True, check=True).stdout.splitlines()
assert actual == expected
print(f"{len(actual)} public Book transitions matched SQLite owner, unsigned OID order and live counts")
