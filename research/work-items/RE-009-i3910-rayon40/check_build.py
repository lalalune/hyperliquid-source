"""Check fresh sections and predictions, allowing path-dependent symbol labels only."""
import copy
import json
from pathlib import Path
import re
import sys

from objects import validate,require

HERE = Path(__file__).resolve().parent
ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
TOKEN = re.compile(r"Cs[0-9A-Za-z]+_|B[0-9a-zA-Z]{0,3}_|17h[0-9a-f]{16}E$|(?<=anon\.private\.)[0-9]+$")


def index(text):
    num = 0
    for c in text:
        num = 62*num + ALPHABET.index(c)
    return num+int(bool(text))


def signature(name,group,key,aliases):
    out = ""
    start = 0
    shifts = []
    for match in TOKEN.finditer(name):
        label = match.group()
        out += name[start:match.start()]
        start = match.end()
        if label.startswith("B"):
            # v0 backreferences are relative to the first character after _R.
            # A disambiguator may use a shorter or longer base-62 spelling.
            addr = name.index("_R")+2+index(label[1:-1])
            if addr>=match.start():  # A literal such as GLOBAL_PANIC_COUNT
                out += label
                continue
            value = addr-sum(n for pos,n in shifts if pos<=addr)
            out += f"B[{value}]"
        else:
            if label.startswith("Cs"):
                domain = ("crate",group)
                shifts.append((start,len(label)))
            elif label.startswith("17h"):
                domain = ("legacy",group)
            else:
                domain = ("private",group,key)
            names = aliases.setdefault(domain,{})
            out += str((domain[0],names.setdefault(label,len(names))))
    return out+name[start:]


def normalized(objs):
    out = copy.deepcopy(objs)
    labels = {}
    for k in sorted(out):
        item = out[k]
        group = item["group"]
        item["symbol"] = signature(item["symbol"],group,k,labels)
        for f in item["fields"]:
            f[1] = signature(f[1],group,k,labels)
    return out


def compare_objects(old,new):
    validate(new)
    require(normalized(old)==normalized(new),"changed compiler section or edge")
    diffs = 0
    for k in sorted(old):
        before,after = old[k],new[k]
        diffs += before["symbol"]!=after["symbol"]
        diffs += sum(x[1]!=y[1] for x,y in zip(before["fields"],after["fields"],strict=True))
    return diffs


def comparison(obj,prediction):
    p = copy.deepcopy(prediction)
    for plan in p["plans"].values():
        for f,source in zip(plan["fields"],obj[plan["key"]]["fields"],strict=True):
            require([f["offset"],f.pop("name"),f["kind"],f["addend"]]==source,"compiler name mismatch")
    return p


def main():
    old = json.loads((HERE/"objects.json").read_bytes())
    new = json.loads(Path(sys.argv[1]).read_bytes())
    print("PASS 37 whole sections, changed label occurrences",compare_objects(old,new))
    if len(sys.argv)==3:
        orig = json.loads((HERE/"prediction.json").read_bytes())
        pred = json.loads(Path(sys.argv[2]).read_bytes())
        require(comparison(old,orig)==comparison(new,pred),"changed address, code or unwind prediction")
        print("PASS same 50 fields, candidates, witnesses, code and metadata")
    checks = 0
    for item,key in (("a","body"),("b","fde"),("c","lsda"),("list","cie"),("join_a","symbol")):
        bad = copy.deepcopy(new)
        bad[item][key] = "00"+bad[item][key][2:] if key=="symbol" else "aa"+bad[item][key][2:]
        try:
            compare_objects(old,bad)
        except ValueError:
            checks += 1
    for i,value in enumerate((191,"other",2,-3)):
        bad = copy.deepcopy(new)
        bad["a"]["fields"][0][i] = value
        try:
            compare_objects(old,bad)
        except ValueError:
            checks += 1
    require(checks==9,"compiler corruption accepted")
    print("PASS rejected nine compiler mutations")


if __name__=="__main__":
    main()
