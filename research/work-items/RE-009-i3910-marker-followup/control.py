"""Capture two extra source controls with the unmodified marker reference classifier."""
import sys
from pathlib import Path

PROBE = Path("research/work-items/RE-009-i3910-marker-reference")
sys.path.insert(0, str(PROBE.resolve()))
import check as original  # noqa: E402
import linked  # noqa: E402


def main(output, binary, mode):
    original.require(mode in ("diagnostic", "shift"), "control")
    target = original.refs.Target()
    before = original.prior(target)
    output.mkdir(exist_ok=True)
    report = original.capture(target, binary, output, mode)
    original.compare(target, before, report)
    if mode == "diagnostic":
        record = original.load(PROBE / "diagnostic.json")
        site = record["field"]["offset"]
        hub = report["records"][0]
        field, = [f for f in hub["fields"] if f["offset"] == site]
        original.require(field == record["field"], "historical failure changed")
        edge, = [e for e in report["links"][0]["edges"] if e["offset"] == site]
        helper = linked.Link(binary).img.body(int(edge["to"], 16), edge["bytes"])
        report["helper"] = helper.hex()
        mask = [(at, 4) for at in field["compiled"]["fields"]]
        mask_bytes = original.refs.raw_equal.closure.masked
        original.require(mask_bytes(helper, mask) == mask_bytes(bytes.fromhex(record["linked"]), mask),
                         "different diagnostic helper")
    original.write(output / (mode + ".json"), report)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
