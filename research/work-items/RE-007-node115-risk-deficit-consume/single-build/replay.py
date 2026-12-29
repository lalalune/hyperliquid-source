"""RE-007 #3916. Compare both consumers in one codegen partition. MIT."""
import json
import sys
from pathlib import Path

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base / "consumer-placement"))
import check as placement
from check import check, v


def objects(binary, count):
    files = sorted(binary.parent.glob(binary.name + ".recon.*-cgu.*.rcgu.o"))
    check(binary.is_file() and len(files) == count, "build extent")
    units = {}
    for file in files:
        for key, value in v.functions(file.read_bytes()).items():
            if "13ListVecFolder" in key and ("7consume" in key or
                    ("12consume_iter" in key and "5alloc3vec3Vec" in key)):
                check(key not in units, "duplicate")
                units[key] = (file.name, *value)
    check(len(units) == 2, "pair")
    outer, = [k for k in units if "7consume" in k]
    inner, = [k for k in units if "12consume_iter" in k]
    check(units[outer][2][1]["symbol"] == inner, "different instantiation")
    return {n: dict(unit=f, symbol=k, body=b.hex(), relocations=r)
            for n,k in zip(("consume","collect"), (outer,inner))
            for f,b,r in [units[k]]}


def replay():
    baseline, a, b = [Path(x).resolve() for x in sys.argv[1:]]
    check(a.parent != b.parent, "two roots")
    old = objects(baseline, 10)
    new = objects(a, 32)
    check(new == objects(b, 32), "two builds")
    t = v.Target()
    ref = json.loads((base/"consumer-placement/result.json").read_text(encoding="utf-8"))
    check(ref["target"] == v.TARGET_SHA256, "target")
    for n in new:
        record = ref[n]
        check(new[n]["body"] == record["raw"], "raw object")
        rows = new[n]["relocations"]
        for row, (off,kind,key,dest) in zip(rows,record["edges"],strict=True):
            check((row["offset"], row["kind"], row["addend"]) == (off,kind,-4)
                  and key in row["symbol"] and placement.bindings[key] == (kind,dest),
                  "call binding")
        check(json.loads(json.dumps(placement.place(t,n,int(record["start"],16)))) == record, "placement")
    before = bytes.fromhex(old["collect"]["body"])
    after = bytes.fromhex(new["collect"]["body"])
    check(old["consume"]["body"] == new["consume"]["body"] and
          len(before) == 262 and len(after) == 278 and before[:198] == after[:198]
          and before[198] == 0x74 and after[198] == 0x75, "cleanup split")
    check([sum(r["symbol"] == "_Unwind_Resume" for r in x["collect"]["relocations"])
           for x in (old,new)] == [1,2], "resume sites")
    return dict(target=ref["target"], default=old, units32=new,
                comparison={n:ref[n] for n in new})


if __name__ == "__main__":
    print(json.dumps(replay(), indent=2, sort_keys=True))
