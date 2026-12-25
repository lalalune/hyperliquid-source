"""Exercise all three live registry states in memory. No registry is written."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from replay import HERE, PRIOR, digest, edges, live, read, reject, require


class Trial(edges.Registry):
    def __init__(self, source, window, additions):
        self.elf = source.elf
        self.pins = dict(source.pins)
        self.code = dict(source.code)
        self.objects = dict(source.objects)
        self.code[window["start"]] = window
        for row in additions["data_windows"]:
            self.objects.pop(row["address"], None)
        if window == additions["windows"][0]:
            self.pins.update(additions["evidence_sha256"])
            for row in additions["data_windows"]:
                self.objects[row["address"]] = row
        self.starts = sorted(self.objects)

    def evidence(self, path):
        path = Path(path)
        if path.parent.name == HERE.name:
            raw = (HERE / path.name).read_bytes()
            require(self.pins[str(path)] == digest(raw), "packet evidence changed")
            return raw
        if path.parent.name == PRIOR.name:
            return (PRIOR / path.name).read_bytes()
        return super().evidence(str(path))


def main():
    additions = json.loads(Path(sys.argv[1]).read_bytes())
    current, = additions["windows"]
    priors = read("prior.json")
    report = read("records.json")
    elf = edges.Elf()
    reg = edges.Registry(elf)
    for entry in (priors["historical"], priors["normalized"], current):
        live(Trial(reg, entry, additions), additions, report)
    bad = deepcopy(current)
    bad["prior_candidate"]["source"]["body_sha256"] = "0"*64
    reject(live, Trial(reg, bad, additions), additions, report)
    bad = deepcopy(priors["normalized"])
    bad["relocations"]["pointer"][1] = 1
    reject(live, Trial(reg, bad, additions), additions, report)
    trial = Trial(reg, current, additions)
    row = additions["data_windows"][0]
    trial.objects[row["address"]] = dict(row, size=row["size"]+1)
    reject(live, trial, additions, report)
    print("PASS three registry states. Rejected changed provenance, old mask pointer and overlapping data.")


if __name__ == "__main__":
    main()
