"""Static amount fallback trace and unmodified rustc object comparison."""
from pathlib import Path
import hashlib
import runpy
import subprocess as sp
import tempfile

here = Path(__file__).resolve().parent
b = runpy.run_path(str(here.parent / "returning-total/replay.py"))
window, image = b["window"], b["image"]


def check(name, start, end, slot, table, thunk, stop, indirect, select, cold, field, size_of_value):
    target = image.get(start, end-start)
    window(start, end, start, end)
    caller = window(0x44a9430, 0x44a97af, select-14, select+14)
    caller.update(window(0x44a9430, 0x44a97af, cold, cold+70))
    once = window(0x5c87d50, 0x5c87f6c, 0x5c87d50, 0x5c87e47)
    init = window(thunk, stop, thunk, stop)
    assert once[0x5c87e44] == ("call", "qword ptr [rax + 0x20]")
    assert init[indirect] == ("call", "qword ptr [rbx]")
    for site, expected in [(select+3, slot), (cold, slot), (cold+22, slot+size_of_value),
                           (cold+29, table), (cold+56, 0x64df9f0)]:
        size = 6 if caller[site][0] == "call" else 7
        dest = site+size+int.from_bytes(image.get(site+size-4, 4), "little", signed=True)
        assert dest == expected
    for p, va in [(slot, start), (table+32, thunk), (0x64df9f0, 0x5c87d50)]:
        assert b["rel"][p][:2] == (8, va)
        print(hex(p), b["rel"][p], flush=True)
    assert int.from_bytes(image.get(slot+size_of_value, 4), "little") == 3

    def compile_body(mutant):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for filename in ("amount.rs", "lib.rs"):
                source = b["src"].with_name(filename).read_text()
                if mutant and filename == "amount.rs":
                    assert source.count(field) == 1
                    source = source.replace(field, field[:-2]+"1,")
                (root/filename).write_text(source)
            sp.run(["rustc", "--edition=2021", "-O", "--crate-type=lib", "--emit=obj",
                    "lib.rs", "-o", "weights.o"], cwd=root, check=True)

            def read(flag):
                return sp.check_output(["readelf", "-W", flag, "weights.o"], cwd=root, text=True)
            symbol, = [r.split() for r in read("-s").splitlines()
                       if name in r and " FUNC " in r and "7default" in r]
            print(" ".join(symbol), flush=True)
            section = ".text."+symbol[-1]
            assert int(symbol[1], 16) == 0 and ".rela"+section not in read("-S")
            sp.run(["objcopy", "--dump-section", section+"=body", "weights.o"], cwd=root, check=True)
            body = (root/"body").read_bytes()
            assert len(body) == int(symbol[2])
            print("mutant", mutant, body.hex(), hashlib.sha256(body).hexdigest(), flush=True)
            return body

    for _ in range(2):
        assert compile_body(False) == target
    assert compile_body(True) != target
    for offset in range(len(target)):
        damaged = bytearray(target)
        damaged[offset] ^= 1
        assert damaged != target
    print(dict(raw_equal=len(target), total=len(target), rejected=len(target), builds=2), flush=True)




if __name__ == "__main__":
    check("HeldFallback", 0x3d25c00, 0x3d25c32, 0x64fd958, 0x6476b20,
          0x3c4c590, 0x3c4c5f6, 0x3c4c5b0, 0x44a94dd, 0x44a971f, "_field_48: 0,", 80)
