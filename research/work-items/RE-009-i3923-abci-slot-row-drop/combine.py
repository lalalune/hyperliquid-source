"""Reuse the tuple build with an explicit tagged layout for both ownership phases."""
from pathlib import Path
import sys

import rebuild
from revm import build, require

HERE = Path(__file__).resolve().parent
compare = rebuild.compare


def model(source):
    src = rebuild.model(source)
    src = src.replace("struct Scan<K, V>", (HERE/"consume.rs").read_text()+"\nstruct Scan")
    src = src.replace("Scan<SlotKey, U256>", "Scan")
    src = src.replace("Vec<(K, Result<V, ScanError>)>", "Vec<Row>")
    src = src.replace("-> Result<V, ScanError>", "-> Value<V, ScanError>")
    src = src.replace("from_rmp(input).map_err(|e| {", "convert(from_rmp(input), |e| {")
    src = src.replace("(k, decode(value))", "Entry(k, decode(value))")
    src = src.replace("for (key, value) in &rows", "for Entry(key, value) in &rows")
    src = src.replace("if let Ok(old) = value", "if let Value::Present(old) = value")
    src = src.replace("rows.into_iter().map(|(k, _)| k)", "consume(rows).into_iter().map(|Entry(k, _)| k)")
    return src.replace("self.0.next().map(|(key, _)| key)", "self.0.next().map(|Entry(key, _)| key)")


def configure(p, commands):
    db = rebuild.configure(p, commands)
    cmd = commands[-1]
    if "--five" not in sys.argv:
        cmd[cmd.index("-Ccodegen-units=5")] = "-Ccodegen-units=7"
    (p/"rows.rs").write_bytes((HERE/"entry.rs").read_bytes())
    return db


if __name__ == "__main__":
    dest = rebuild.dest = Path(sys.argv[1])
    require(dest.resolve().is_relative_to(Path("work").resolve()) and not dest.exists(), "fresh work directory")
    this = sys.modules[__name__]
    build(None, None, this, True, this)
