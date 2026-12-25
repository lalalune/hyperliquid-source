"""Position-informed diagnostic. Only insert whitespace into an isolated source copy."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def position(path, first, after, row, lines, coordinates):
    before = (HERE / path).read_text()
    start = before.index(first)
    stop = before.index(after, start)
    prefix = before[:start]
    result = prefix + "\n" * (row - prefix.count("\n") - 1) + lines + before[stop:]
    if "".join(before.split()) != "".join(result.split()):
        raise ValueError("non-whitespace change")
    for i, j, word in coordinates:
        if not result.splitlines()[i - 1][j - 1:].startswith(word):
            raise ValueError(f"{path}:{i}:{j}")
    target = dest / path
    if target.samefile(HERE / path) or target.read_text() != before:
        raise ValueError("expected a separate copy of the probe")
    target.write_text(result)


if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve()
    position(
        "db/src/db_hub.rs", "    fu::ensure_directory(dir)", "    let _ = &*BUILD_MODE;", 61,
        """    fu::ensure_directory(dir)
                                       .unwrap();
    let db: &rocksdb::DB = &***hub
        .dbs
        .get(&shard)
            .unwrap();
    { let s = shard; let d = dir; let path = format!("{d}/{s}"); create_checkpoint(db, &path)
            .unwrap(); }
""", [(62, 41, "unwrap"), (66, 14, "unwrap"), (68, 14, "unwrap")])
    position(
        "base/src/fu.rs", "    touch(path)\n", "}\n", 256, " " * 22 + "touch(path)\n",
        [(256, 23, "touch")])
    print("Position control only: db/src/db_hub.rs 62:41, 66:14, 68:14; base/src/fu.rs 256:23")
