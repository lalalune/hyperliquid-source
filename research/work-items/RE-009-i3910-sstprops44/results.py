"""Validate native metadata, data iterator results, and the Rust parser."""
from collections import Counter
from pathlib import Path
import sys

from cases import BASE, MAX, OFF, ORDER, generate

HERE = Path(__file__).resolve().parent


def validate(native_file, rust_file):
    requests = generate()
    native = native_file.read_text(encoding="utf-8").splitlines()
    assert native[0] == f"# bytewise leveldb.BytewiseComparator max {MAX}"
    for line,applied in zip(native[1:5], [0,42,MAX,OFF], strict=True):
        seq = 0 if applied==OFF else applied
        assert line == (f"# iterator {applied} separator 137 first {seq} data {seq} "
                        f"equal 1 earlier {0 if seq else -1}")
    actual = {}
    for line in native[5:]:
        label,*fields = line.split()
        assert label not in actual
        actual[label] = fields
    rust = rust_file.read_text(encoding="utf-8").splitlines()
    assert len(rust) == len(requests)
    counters = Counter()
    for (name,(request,want,native_want)),observed in zip(requests.items(),rust,strict=True):
        key,answer = observed.split(" ",1)
        assert key == name, (key,name)
        if want in {"Index","Compressed","Stored"}:
            assert answer.startswith(want+"("), (name,want,answer)
        else:
            assert answer == want, (name,want,answer)
        mode = request.split(" ",2)[1]
        counters[mode]+=1
        if mode == "R":
            assert name not in actual
            continue
        fields = actual.pop(name)
        if native_want == "2":
            assert fields==["2"],(name,fields)
            counters["corruption"]+=1
            continue
        assert ["0",*native_want.split()[1:]]==fields[:5],(name,fields,native_want)
        assert len(fields)==(11 if mode=="I" else 7)
        counters["opened"]+=1
        if want=="UnsupportedComparator":
            assert name.startswith("order-")
            assert fields[6].lower()==name[6:].replace("empty","-")
            counters["restrict"]+=1
        elif name not in ("neighbor","null-first","defaults"):
            assert fields[6]==ORDER.hex().upper(), (name,fields[6])
        if name.startswith("sst-"):
            info=BASE["tables"]["positive"][name[4:]]
            assert int(fields[5]) == info["seq"]
        if mode=="I":
            seq=fields[4] if int(fields[4])!=OFF else "0"
            assert fields[7:]==[seq,"1",seq,"1"],(name,fields)
    assert not actual
    assert counters == Counter(I=93,O=30,R=39,corruption=16,opened=107,restrict=4)
    # The two original mislabeled requests are now explicit controls.
    original = dict(s.split(" ",1) for s in (HERE/"initial.log").read_text(encoding="utf-8").splitlines())
    revised = dict(s.split(" ",1) for s in rust)
    assert len(original)==160
    assert original.pop("limit")==revised.pop("tiny-limit")
    assert original.pop("overlap-meta")==revised.pop("short-handle")
    revised.pop("limit")
    revised.pop("overlap-meta")
    assert original == revised
    print("Rust 162 expectations, native 123 opens (107 success, 16 corruption)")
    print("93 native two-key reads, 4 direct iterator controls, 4 explicit comparator exclusions")
    print("39 Rust-only controls, initial limit and handle results preserved")


if __name__=="__main__":
    root=Path(sys.argv[1]) if len(sys.argv)>1 else HERE
    validate(root/"native-results.log",root/"rust-results.log")
