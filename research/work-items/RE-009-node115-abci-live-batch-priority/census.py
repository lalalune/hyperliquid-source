"""Register the live partition and its nested Chain::fold only."""
from pathlib import Path

WINDOW_PREFIX = "node115-abci-live-batch-priority-"
D = "research/work-items/" + Path(__file__).resolve().parent.name
SPECS = [
    (0x22ee150, 2308, "Live batch checked action partition"),
    (0x2b7f060, 818, "Chain::fold over four checked action buckets"),
]


def build_delta(records, bodies_sha, census_sha):
    path, body = D + "/census.json", D + "/bodies.bin"
    windows = []
    for i,(start,size,label) in enumerate(SPECS):
        r = records[i]
        if ((r["start"],r["end"]) != (start,start+size) or r["hits"] != [start]
                or not r["comparison"]["relocation_qualified"]):
            raise ValueError(label)
        w = dict(id=WINDOW_PREFIX+format(start,"x"),component="abci",target="node115",
                 start=start,end=start+size,label=f"{label} ({hex(start)})",
                 target_body_sha256=r["target_body_sha256"],
                 boundary_basis="Complete #115 indexed FDE, Rust STT_FUNC and batch call chain",
                 source_kind="Rust 1.95.0 checked action priority probe",
                 source=dict(path=body,encoding="binary",offset=0 if i == 0 else SPECS[0][1],
                             length=size,body_sha256=r["source_body_sha256"]),
                 evidence=path,relocations=dict(path=path,pointer=["models",i,"relocations"]))
        if i == 1:
            w.update(dependency="rust-core",source_kind="Rust 1.95.0 core over owning checked row iterators")
        windows.append(w)
    return dict(windows=windows,evidence_sha256={path:census_sha,body:bodies_sha})
