DOC = (
    "Replay the codegen-unit design of this packet offline (diagnostic, not part of the build recipe). "
    "cgusim-evmrpc.json is the --dump of research/work-items/RE-012-node115-tcp-write-polls/cgusim.py for the "
    "harness evmrpc crate (256-unit diagnostic build). Unit totals are first corrected to rustc own "
    "codegen_unit_size_estimate values (rustc_initial), then the RE-012 merge rule is run for 1..22 units. "
    "OK marks unit counts where RpcModule::new and Arc::drop_slow for Forwarder share a unit and "
    "forwarder_module is elsewhere, the placement node 115 shows."
)
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("cgusim", ROOT / "research/work-items/RE-012-node115-tcp-write-polls/cgusim.py")
cgusim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cgusim)

d = json.loads((HERE / "cgusim-evmrpc.json").read_text())
initial = {k: set(v) for k, v in d["initial"].items()}
size = dict(d["size"])
totals = {}
for item, units in initial.items():
    for u in units:
        totals[u] = totals.get(u, 0) + size[item]
ri = d["rustc_initial"]
pairs = ri.items() if isinstance(ri, dict) else enumerate(ri)
for u, s in pairs:
    u = int(u)
    if s != totals.get(u, 0):
        key = "pad" + str(u)
        initial[key] = {u}
        size[key] = s - totals.get(u, 0)
        print("unit", u, "size corrected from", totals.get(u, 0), "to", s)


def one(rx):
    hits = [k for k in initial if re.search(rx, k)]
    assert len(hits) == 1, (rx, hits)
    return hits[0]


new = one(r"RpcModule::\x3cforwarder::Forwarder\x3e::new$")
slow = one(r"Arc::\x3cforwarder::Forwarder\x3e::drop_slow$")
caller = one(r"fn forwarder::forwarder_module$")
for n in range(1, 23):
    pred, _ = cgusim.simulate(initial, size, n)
    a, b, c = pred[new], pred[slow], pred[caller]
    ok = "OK" if a == b and a != c else ""
    print(n, "new", sorted(a), "drop_slow", sorted(b), "forwarder_module", sorted(c), ok)
