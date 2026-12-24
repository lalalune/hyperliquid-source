"""Independent raw recheck of the native-library code denominator for #11391."""
from collections import Counter
from hashlib import file_digest, sha256
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTRY = Path("research/byte-windows.json")


def digest(p):
    with p.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def main():
    registry = json.loads(REGISTRY.read_bytes())
    target = registry["targets"]["node115"]
    node = Path(target["path"])
    assert digest(node) == target["sha256"] == SHA
    pins = registry["evidence_sha256"]
    checked, ids, sources = set(), set(), Counter()
    native = []
    for part in [None, *registry["shards"]]:
        entries = registry if part is None else json.loads(Path(part).read_bytes())
        assert entries["schema_version"] == 1
        for row in entries["windows"]:
            if row.get("dependency") == "native-libraries":
                assert row["target"] == "node115"
                native.append(row)
    bodies, prior = sha256(), 0
    with node.open("rb") as fp:
        text = ELFFile(fp).get_section_by_name(".text")
        for row in sorted(native, key=lambda r: r["start"]):
            name, a, b = row["id"], row["start"], row["end"]
            assert name not in ids and prior <= a < b
            ids.add(name)
            prior = b
            src = row["source"]
            assert row.get("comparison_mode", "offset-aligned") == "offset-aligned"
            assert src.get("length", b-a) == b-a and src["encoding"] == "binary"
            for file in (row["evidence"], src["path"]):
                if file not in checked:
                    assert Path(file).resolve().is_relative_to(Path.cwd())
                    assert digest(Path(file)) == pins[file]
                    checked.add(file)
            with Path(src["path"]).open("rb") as f:
                f.seek(src.get("offset", 0))
                raw = f.read(b-a)
            assert text["sh_addr"] <= a < b <= text["sh_addr"] + text["sh_size"]
            fp.seek(text["sh_offset"] + a - text["sh_addr"])
            assert len(raw) == b-a and raw == fp.read(b-a)
            assert sha256(raw).hexdigest() == src["body_sha256"] == row["target_body_sha256"]
            bodies.update(a.to_bytes(8, "little") + b.to_bytes(8, "little") + raw)
            sources[src["path"]] += b-a
    assert len(ids) == 12353 and sum(sources.values()) == 7132888
    print("RE-002 #11391 Linux x86-64 node #115", SHA)
    print("raw native code windows", len(ids), "bytes", sum(sources.values()), "pinned files", len(checked))
    print("no masks or internal overlaps, sorted (u64le start, u64le end, bytes)", bodies.hexdigest())
    for k in sorted(sources):
        print(sources[k], pins[k], k)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires assertions")
    main()
