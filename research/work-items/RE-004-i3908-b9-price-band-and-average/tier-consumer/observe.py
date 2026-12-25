
import json
import subprocess

base = Path("work/i3908/consumer")
risk = Path("research/work-items/RE-007-risk-tier-115")
init = 0x38dfb50
assert dyn[array][:2] == (8, init)
assert (init, init+1450) in bounds
assert im.get(init, 1450) == (risk/"placed.bin").read_bytes()
print("reference initializer", hex(init), elf.sha(im.get(init, 1450)))
static, = {r[3] for r in resolver[2] if "BUILTINS" in r[3]}
assert [r[0] for r in resolver[2] if r[3] == static] == [27, 46, 337, 359]


def storage(n):
    deps = base/f"build{n}/x86_64-unknown-linux-gnu/release/deps"
    obj, = [p for p in deps.glob("hl_i3908_b9_bin-*hl_i3908_b9_l1*.o")
            if (".rela.data."+static).encode() in p.read_bytes()]
    data = obj.read_bytes()
    sections = {s["name"]: data[s["offset"]:s["offset"]+s["size"]] for s in elf.sections(data)}
    cell = sections[".data."+static]
    assert len(cell) == 8200 and cell == im.get(array, 8200)
    table = subprocess.check_output(["readelf", "-rW", obj], text=True)
    line, = table.split("Relocation section '.rela.data."+static+"'")[1].split("\n\n")[0].splitlines()[2:]
    loc, _, kind, val, name, sign, add = line.split()
    assert (int(loc, 16), kind, int(val, 16), sign, add) == (0, "R_X86_64_64", 0, "+", "0")
    assert "FnOnce9call_once" in name
    body = sections[name]
    print(n, static, elf.sha(cell), line, "initializer comparison", len(body), "vs 1450", elf.sha(body))
    return cell, body


assert storage(1) == storage(2)
for site, code in [
    (0x3c4315d, "83fa32732f"),
    (0x38dfbe6, "41bf01000000"),
    (0x38dfc66, "4488bc24a0000000"),
    (0x420aee1, "8b41183c14b9140000000f42c80fb6c1"),
    (0x420af05, "b803000000"),
]:
    assert im.get(site, len(code)//2).hex() == code
    print("selection", hex(site), code)
limit = im.get(0x3c4315f, 1)[0]
cap = im.get(0x420aee5, 1)[0]
empty_value = im.get(0x420af06, 1)[0]
# Synthetic custom keys 50..304 carry values 1..255. ID zero is empty.
expected = [empty_value] + [min(x, cap) for x in range(1, limit)] + [
    min(x, cap) for x in range(1, 256)]
tests = (base/"tests.log").read_text()
for shape in ("false", "true"):
    values = json.loads(tests.split("selected "+shape+" ")[1].splitlines()[0])
    assert values == expected
    for j in range(len(values)):
        wrong = values.copy()
        wrong[j] ^= 1
        assert wrong != expected
    print("tree", shape, "target-derived checks", len(values), "mutations", len(values))
