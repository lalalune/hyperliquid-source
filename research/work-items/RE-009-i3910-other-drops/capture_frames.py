"""Read independent STT_FUNC and unwind metadata from rustc's saved objects."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from unwind_compare_115 import Object


def capture(row):
    obj = Object((Path(str(row["cgu"])) / row["object"]).read_bytes())
    (sec,) = (i for i in range(len(obj.sh)) if obj.section_name(i) == row["section"])
    (symbol,) = (obj.symbol(j) for j, (_, typ, idx, va, length) in enumerate(obj.syms)
                 if idx == sec and typ == 2 and va == 0 and length * 2 == len(row["text"]))
    assert obj.section(sec).hex() == row["text"]
    frame = obj.frame(sec, 0)
    assert frame["range"] * 2 == len(row["text"])
    return {"section": row["section"], "symbol": symbol, "frame": frame}


compiled = [capture(row) for row in json.loads(Path("fresh.json").read_text())]
print(json.dumps(compiled, default=lambda b: b.hex(), indent=2, sort_keys=True))
