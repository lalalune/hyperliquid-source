"""Compare structured response bytes with the standard Python JSON writer."""
import json
import random
import subprocess
import tempfile
from pathlib import Path

rng = random.Random(115)
texts = ["", *map(chr,range(128)), "snow 雪", "𐀀", chr(0x10ffff), "abc/<>", "x"*257]
for _ in range(300):
    points = [rng.choice([rng.randrange(128),rng.randrange(0x80,0xd800),rng.randrange(0xe000,0x110000)]) for _ in range(12)]
    texts.append("".join(map(chr,points)))
inputs = [" ".join(format(ord(c),"x") for c in s) for s in texts]
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    dep = json.dumps(str(Path("src/node115-raw-response-translation").resolve()))
    (root/"Cargo.toml").write_text('[package]\nname="observe-error-data"\nversion="0.1.0"\nedition="2024"\n'
                                  '[[bin]]\nname="observe"\npath="observe.rs"\n[dependencies]\n'
                                  'node115-raw-response-translation={path='+dep+'}\n', encoding="utf-8")
    (root/"observe.rs").write_bytes(Path(__file__).with_name("observe.rs").read_bytes())
    run=subprocess.run(["cargo","run","--quiet","--offline","--manifest-path",str(root/"Cargo.toml")],
                       input="\n".join(inputs)+"\n", capture_output=True, text=True, check=True)
lines=run.stdout.splitlines()
assert len(lines)==len(texts)
for s,line in zip(texts,lines):
    obj={"z"+s:s,"a":[{"k":s},None]}
    golden=json.dumps(obj,ensure_ascii=False,separators=(",",":")).encode()
    assert bytes.fromhex(line)==golden
print(f"{len(texts)} structured error payloads matched Python JSON byte-for-byte")
