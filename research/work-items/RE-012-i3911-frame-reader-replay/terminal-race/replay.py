"""Offline #115 exact-read exits and body ownership across suspension."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import verify as v

image = v.X.load_image()
for start in (0x5ab4390, 0x2b788e0, 0x5ab3a50, 0x2b780d0, 0x2b698f0):
    print("FDE", *map(hex, image.exact_fde(start)))
for slot in (0x64df598, 0x64df4a0, 0x64e0750, 0x64e1358):
    print(hex(slot), hex(image.relative()[slot]))

class Trace(v.Run):
    body = None

    def calloc(self, m):
        super().calloc(m)
        assert self.body is None
        self.body = (m.regs[v.X.RAX], m.regs[v.X.RSI])

    def free(self, m):
        assert self.body == (m.regs[v.X.RDI], m.regs[v.X.RSI])
        self.body = None
        super().free(m)

    def io_to_error(self, m):
        assert self.errors[m.regs[v.X.RDI]][0] in ("io", "io_new")
        super().io_to_error(m)

def race(reader, phase, end, patch=None):
    prefix = {"header": "00", "raw": v.frame(6, 0) + "61",
              "encoded": v.frame(6, 1) + "01"}[phase]
    script = prefix + ";p|T00;" + end
    run = Trace(image, reader, dict(time_header=True, desc="race", limit=6), patch)
    polls = []
    for events, expired in v.parse_script(script):
        polls.append(run.poll(events, expired))
        assert (run.body is not None) == (not expired and phase != "header")
    assert run.frees == run.allocs == ([] if phase == "header" else [6])
    assert not run.alerts and not run.observer
    assert run.timer_polls == 1 + (end == "p")
    print(reader, phase, end, "timer polls", run.timer_polls,
          "released", run.frees, polls[-1]["result"])
    return dict(reader=reader, case=phase+"_"+end, time_header=1, desc="race",
                limit=6, script=script, polls=polls, alerts=[], observer=[])

rows = []
for reader, sites in (("rpc", (0x5ab3af4, 0x5ab3af4)),
                      ("listener", (0x2b781cc, 0x2b69a19))):
    for phase in ("header", "raw", "encoded"):
        for end in "exp":
            rows.append(race(reader, phase, end))
        site = sites[phase != "header"]
        assert image.blob[image.offset(site)] == 37
        print("control", hex(site))
        changed = race(reader, phase, "e", {site: 21})
        assert changed["polls"][-1]["result"][2] == "kind21"
        assert rows[-3]["polls"][-1]["result"][2] == "kind37"
tsv = "".join(line.rstrip("\t") + "\n" for line in v.tsv_rows(rows).splitlines())
if sys.argv[1:] == ["--write"]:
    (here / "vectors.tsv").write_text(tsv, encoding="utf-8")
assert tsv == (here / "vectors.tsv").read_text(encoding="utf-8")
