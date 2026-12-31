"""RE-010 #3924. Two nested action key routers from one Rust section."""
import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-fp-ad-recording-keys-"


def build_delta(records, bodies_sha, census_sha):
    base = str(HERE.relative_to(HERE.parents[2]))
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
            label=f"Nested action key selector {r['start']:#x}",
            component="action-dispatch", target="node115", start=r["start"], end=r["end"],
            boundary_basis="Complete #115 .eh_frame FDE, parent call and complete unplaced rustc text section",
            target_body_sha256=r["target_body_sha256"], source_kind="first-party rebuild",
            source=dict(path=bodies, encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]), evidence=census,
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main():
    import routers

    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    doc = dict(target_sha256=routers.d.SHA, records=[])
    bodies = bytearray()
    print(HERE.name, routers.d.SHA)
    routers.append(doc, bodies)
    for name, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode()), ("bodies.bin", bodies)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        routers.check(path.read_bytes() == data, "packet drift " + name)


if __name__ == "__main__":
    main()
