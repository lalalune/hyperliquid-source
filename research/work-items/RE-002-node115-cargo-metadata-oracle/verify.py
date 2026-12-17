"""Check the proven crate builds. Default: metadata recomputation and target constants. --rustc also rebuilds each TypeId."""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cargo_metadata, target_ids, typeid_probe  # noqa: E402


def main(argv):
    rows = (HERE / "fixture-units.tsv").read_text().splitlines()
    values = cargo_metadata.evaluate(rows)
    ours = sorted((r.split("\t")[8].replace("-", "_"), values[r.split("\t")[0]]) for r in rows if r.split("\t")[5] == "build")
    cargo = sorted(tuple(r.split("\t")) for r in (HERE / "fixture-cargo-v.tsv").read_text().splitlines())
    cargo = [r for r in cargo if r[0] != "l3"]
    ok = ours == cargo
    print(f"emulator vs cargo -v: {len(ours)} units, equal={ok}")
    node = cargo_metadata.evaluate((HERE / "node-units.tsv").read_text().splitlines())
    data, _ = target_ids.load()
    for row in json.loads((HERE / "proven.json").read_text()):
        crate, item, value, typeid = row["crate"], row["item"], node[row["unit"]], row["typeid"]
        hits = data.count(bytes.fromhex(typeid))
        line = f"{crate}::{item} metadata={value} typeid={typeid} target_hits={hits}"
        ok &= hits >= 1
        if "--rustc" in argv:
            args = crate, row["source"], item
            good = typeid_probe.probe(*args, [value], [typeid]) is not None
            control = typeid_probe.probe(*args, [f"{int(value, 16) ^ 1:016x}"], [typeid]) is None
            line += f" rebuilt={good} control_one_bit_off_misses={control}"
            ok &= good and control
        print(line)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
