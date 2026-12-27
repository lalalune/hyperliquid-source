"""#3925. Trace the user and reserve arguments on two independent node #115 paths."""
from pathlib import Path
import importlib.util
import itertools
import struct

HERE = Path(__file__).resolve().parent
source = HERE.parent / "RE-001-i3925-vaults-bole-receiver/verify.py"
spec = importlib.util.spec_from_file_location("receiver", source)
receiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receiver)
b, x, v = receiver.b, receiver.x, receiver.v
require = receiver.require

SIM, SEARCH, EQUITY, MAXIMUM = 0x5491190, 0x35bf460, 0x36a0040, 0x548f430
REQUEST = b.HEAP_BASE + 0x1000
KEY = REQUEST + 0x4c
RESERVES = b.STORE_S + 0x58
LOCATION = ("l1/src/bole/user_state.rs", 239, 44)


class Boundary(Exception):
    pass


def observe(image, rel, layout, supplied, amount, changes=None):
    h = v.Harness(image, changes)
    h.prepare(False)
    m = h.machine
    q = m.memory
    q.statics[0x64e7830] = EQUITY
    m.real = m.real | {SEARCH}
    q.put_bytes(b.HEAP_BASE, layout.data)
    key = layout.case.addr
    token = layout.case.token()
    user = layout.user_at[key]
    selected = layout.user_at[bytes([255])*20] if supplied else user
    reserve = layout.token_at[token]
    leg = layout.maps[user][3][token]
    q.put_bytes(REQUEST, struct.pack("<8Q", int(amount != 0), amount, 1, 0, b.CTX,
                                     RESERVES, token, selected if supplied else 0) + bytes(12) + key)
    initial = bytes(q.heap[:len(layout.data)])
    seen = []
    original = m.step

    def step(row):
        r = m.regs
        if row.va == v.USERS:
            seen.append(("user", r[x.RDI], q.bytes_at(r[x.RSI], 20)))
        elif row.va == 0x549123d:
            seen.append(("row", r[x.RAX]))
        elif row.va == 0x54912dd:
            seen.append(("tail", r[x.RAX]))
        elif row.va == 0x54913d8:
            seen.append(("max", r[x.RSI], r[x.RDX], q.read(r[x.RSP]+8, 8)))
            raise Boundary
        elif row.va == 0x549175d:
            seen.append(("equity", r[x.RSI], image.location(r[x.RDX], rel)))
            raise Boundary
        elif row.va == v.BOLE:
            seen.append(("conversion", r[x.RSI], r[x.RDX], r[x.RCX], r[x.R8]))
        elif row.va == 0x3694a3b:
            seen.append(("reserve", r[x.RAX], r[x.RDX]))
        elif row.va == 0x3694b17:
            seen.append(("leg", r[x.RAX], r[x.R12]))
        elif row.va == 0x44a968c:
            seen.append(("credit", q.read(r[x.RSP]+0x20, 1), q.read(r[x.RSP]+0x28, 8)))
        return original(row)

    m.step = step
    try:
        m.run(SIM, {x.RDI: b.OUT, x.RSI: b.STORE_S, x.RDX: REQUEST})
    except Boundary:
        pass
    route = [("user", b.STORE_S, key)]
    expected = [] if supplied else route.copy()
    expected.extend([("row", selected), ("tail", selected+0x20)])
    expected.append(("equity", reserve, LOCATION) if amount else ("max", selected, token, RESERVES))
    require(seen == expected, f"simulation {seen} != {expected}")
    require(bytes(q.heap[:len(layout.data)]) == initial, "simulation changed heap before boundary")
    if token == 0:
        seen.clear()
        h.case = dict(key=key, obj0=b.HOLD_A, obj1=b.CTX, cell=0, store1=0, base=7)
        q.put_bytes(b.CTX, struct.pack("<QQQ", b.HOLD_A, b.CTX, b.STORE_S))
        before = bytes(q.heap[:len(layout.data)])
        result = m.run(v.AMOUNT, {x.RDI: b.CTX, x.RSI: KEY})
        require(bytes(q.heap[:len(layout.data)]) == before, "vault wrote to the heap")
        expected_vault = route + [
            ("conversion", user, 0, 0, RESERVES), ("reserve", reserve, 32),
            ("leg", leg, 16), ("credit", 0, 4400),
        ]
        require(seen == expected_vault, f"vault {seen}")
        require(result == 51, f"vault amount {result}")
    return m.seen


if __name__ == "__main__":
    image = x.load_image(expected=receiver.SHA)
    REL = image.relative()
    require(REL[0x64e7830] == EQUITY and REL[v.SLOT_USERS] == v.USERS, "GOT")
    print(receiver.SHA)
    extents = {SIM: 4772, MAXIMUM: 3191, EQUITY: 441, SEARCH: 146, v.USERS: 434,
               v.AMOUNT: 895, v.BOLE: 649}
    for va, length in extents.items():
        require(image.exact_fde(va) == (va, va+length), f"extent {va:#x}")
    edges = {0x54913d8: MAXIMUM, 0x44a9687: v.BOLE}
    for pc, target in edges.items():
        off = image.offset(pc)
        require(image.blob[off] == 0xe8 and
                pc+5+struct.unpack_from("<i", image.blob, off+1)[0] == target, "call")
    visited = set()
    runs = 0
    for token, forms in itertools.product((0, 7), itertools.product(receiver.FORMS, repeat=3)):
        case = b.Case("chain", parse=("ok", token), store=forms[0], users=forms[1], umap=forms[2],
                      keys=[1, token, 11], user_keys=[bytes(20), b.ADDR, bytes([255])*20],
                      umap_keys=[2, token, 12], value=(11, 22, 33, 4401),
                      rec=(receiver.SCALE+3, receiver.SCALE-1))
        layout = b.Layout(case)
        if not token:
            control = b.Layout(case)
        for fill in (0, 255):
            for address in layout.user_at.values():
                layout.blob(address+32, bytes([fill])*24)
            for supplied, amount in itertools.product((False, True), (0, 1)):
                visited.update(observe(image, REL, layout, supplied, amount))
                runs += 1
    print(runs, "simulation prefixes and", runs//2, "whole vault_amount calls")
    for start, size in extents.items():
        print(hex(start), size, "bytes,", sum(start <= pc < start+size for pc in visited), "PCs")

    for pc, old, new, reason in [
        (0x54911f4, 0x38, 0x30, "simulation"),
        (0x54912dc, 0x20, 0x18, "simulation"),
        (0x3694a3f, 0x58, 0x38, "vault"),
        (0x3694b1b, 8, 0, "vault"),
    ]:
        require(image.blob[image.offset(pc)] == old, "patch site")
        try:
            observe(image, REL, control, True, 0, {pc: new})
        except ValueError as exc:
            require(str(exc).startswith(reason+" "), str(exc))
            print(hex(pc), hex(old), "->", hex(new), reason, "mismatch detected")
        else:
            raise ValueError("missed mutation")
