"""Compare the exchange API and all observable caller words with the node #115 instructions."""
import argparse
import collections
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/scaling"
sys.path.insert(0, str(ROOT / "tools"))
import token_decimal_scaling_115 as native

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "043140db1f03cf49f10d462436a5f385ad28abb3"
SOURCE = "src/exchange/src/token_scaling.rs"


def digest(data):
    return sha256(data).hexdigest()


def fields(values):
    return " ".join(map(str, values))


def cases():
    for exp, value in [(-2, 50), (-1, native.SIGNED_BOUND), (-1, native.U256),
                       (1, native.SIGNED_BOUND*10+9), (1, native.U256), (-128, 12)]:
        yield dict(kind="scaler", exp=exp, value=value)
    for i in range(native.CASES):
        yield native.make_case(i)


def inputs(case):
    if case["kind"] == "scaler":
        return fields(["scaler", case["exp"], *native.words(case["value"])])
    tokens = case["toks"]
    return fields([case["kind"], case["a"], case["tok"], case["b"], case.get("up",0),
                   len(tokens), *(v for pair in tokens for v in pair)])


def answer(img, case):
    got, _, _ = native.execute(img, case)
    if got[0] == "panic":
        return got[1]
    words = native.words(got[3]) if case["kind"]=="scaler" else ()
    return fields([*words, got[2] if got[1] else "none"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    data = native.TARGET.read_bytes()
    if digest(data) != TARGET:
        raise ValueError("wrong node")
    img = native.cpu.Image(data)
    record = dict(target=TARGET, base=BASE, fdes={}, sources={})
    for start,n in native.SIZES.items():
        if native.body_extent(img,start) != n:
            raise ValueError("unexpected FDE")
        record["fdes"][hex(start)] = n
    WORK.mkdir(exist_ok=True,parents=True)
    fixtures = list(cases())
    record["cases"] = collections.Counter(row["kind"] for row in fixtures)
    print(TARGET, record["cases"], flush=True)
    rows = dict(input=[inputs(case) for case in fixtures],
                target=[answer(img,case) for case in fixtures])
    rustc = ["rustc","+1.95.0","--edition=2021","-O","-Coverflow-checks=yes"]
    baseline = subprocess.check_output(["git","show",BASE+":"+SOURCE],cwd=ROOT)
    record["differences"] = {}
    for label,source in (("baseline",baseline),("current",(ROOT/SOURCE).read_bytes())):
        record["sources"][label] = digest(source)
        lib = WORK/"libtoken_scaling.rlib"
        binary = WORK/"check"
        subprocess.run([*rustc,"--crate-type=rlib","--crate-name=token_scaling","-","-o",lib],
                       input=source, check=True)
        subprocess.run([*rustc,HERE/"scaling.rs","--extern",f"token_scaling={lib}","-o",binary],check=True)
        rows[label]=subprocess.check_output([binary],text=True,input="\n".join(rows["input"])+"\n").splitlines()
        delta = collections.Counter()
        for case,want,got in zip(fixtures,rows["target"],rows[label],strict=True):
            if want==got:
                continue
            if case["kind"]!="scaler" or case["exp"]>=0 or got.split()[-1]!=want.split()[-1]:
                raise ValueError((case,want,got))
            delta["refused" if want.endswith("none") else "accepted"]+=1
        record["differences"][label]=delta
        print(label, sum(delta.values()), "changed inputs", dict(delta))
    record["streams"]={}
    for k,lines in rows.items():
        payload=("\n".join(lines)+"\n").encode()
        (WORK/k).write_bytes(payload)
        record["streams"][k]=digest(payload)
    if not record["differences"]["baseline"] or record["differences"]["current"]:
        raise ValueError("expected baseline-only input mutations")
    samples=["\t".join(rows)]
    samples+=["\t".join(r) for i,r in enumerate(zip(*rows.values(),strict=True)) if i<6 or i%1000==0]
    for name,content in [("scaling.json",json.dumps(record,indent=2)),("scaling.tsv","\n".join(samples))]:
        path=HERE/name
        if args.save:
            path.write_text(content+"\n")
        if path.read_text()!=content+"\n":
            raise ValueError(f"{name} changed")


if __name__ == "__main__":
    main()
