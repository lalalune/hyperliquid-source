from pathlib import Path
import json
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-009-i3923-abci-lthash-write-link")
from optional import source, sha, require


def variant(p):
    out = p/"record"
    out.mkdir()
    config = json.loads((p/"build.json").read_bytes())
    for item in ["w2", "target", "db-target", "allocator.rs", "libbitvec.rlib", "librevm_primitives.rlib",
                 "librevm_bytecode.rlib", "librows18.rlib"]:
        (out/item).symlink_to((p/item).resolve())
    s = source()
    require(s == (p/"optional/linked.rs").read_text(), "baseline source")
    s = s.replace("records: Option<Vec<u8>>,\n        unknown: [u64; 19],", "records: Record,")
    s = s.replace("fn prepare() -> [usize; 3];", "fn prepare() -> Stamp;")
    s = s.replace("if let Some(records) = t.db.records.as_mut() {",
                  "let records = &mut t.db.records;\n                    if records.first >= 0 {")
    s = s.replace("fn $record(records: &mut Vec<u8>, aux: [usize; 3], data: Row<'_, $k, $v>);", "")
    s = s.replace("    macro_rules! store {", '    include!("record.rs");\n    macro_rules! store {')
    record = (HERE/"record.rs").read_bytes()
    (out/"record.rs").write_bytes(record)
    config["inputs"]["record.rs"] = sha(record)
    (out/"linked.rs").write_text(s)
    config["inputs"]["linked.rs"] = sha(s.encode())
    subprocess.run(config["commands"][-1], cwd=out, check=True)
    (out/"build.json").write_text(json.dumps(config, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        variant(Path(arg))
