"""Negative control for ue.py: in a copy of the object that pairs the 6,301-byte window 0x51fd0d0, flip one CFA
instruction byte of its FDE (copy a) and add one to the action of its first exception call site (copy b). ue.compare
must then report the window unequal in fde_instructions (a) and in lsda (b), and equal in the other fields.

  python3 control.py OBJDIR      OBJDIR built per objects.json (only OBJDIR/drain is read)
"""
import shutil, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ue  # noqa: E402

START, SIZE = 0x51FD0D0, 6301


def find(objdir):
    for path in sorted((objdir / "drain").rglob("*.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        obj = ue.Obj(path)
        for s in obj.syms:
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == SIZE and obj.record(s) is not None:
                return path, obj, s
    raise ValueError("no object symbol of size %d" % SIZE)


def mutate(objdir, which):
    path, obj, s = find(objdir)
    data = bytearray(path.read_bytes())
    at, cie_at, lsda = obj.fdes[(s["st_shndx"], s["st_value"])]
    if which == "fde":
        eh = obj.elf.get_section(obj.eh_index)
        n, pos = ue.uleb(obj.eh, at + 16)
        data[eh["sh_offset"] + pos + n] ^= 0x01
    else:
        sym = obj.syms[lsda["r_info_sym"]]
        sec = obj.elf.get_section(sym["st_shndx"])
        d = sec.data()
        p = sym["st_value"] + lsda["r_addend"]
        types, p = d[p + 1], p + 2
        if types != 0xFF:
            _, p = ue.uleb(d, p)
        assert d[p] == 1
        _, p = ue.uleb(d, p + 1)
        for _ in range(3):
            _, p = ue.uleb(d, p)
        assert d[p] < 0x7F
        data[sec["sh_offset"] + p] += 1
    tmp = Path(tempfile.mkdtemp())
    (tmp / "drain").mkdir()
    (tmp / "drain" / path.name).write_bytes(bytes(data))
    rows = [r for r in ue.compare(tmp, [dict(objdir="drain")]) if int(r["start"], 16) == START]
    shutil.rmtree(tmp)
    return rows[0]["equal"] if rows else None


def main():
    objdir = Path(sys.argv[1])
    a, b = mutate(objdir, "fde"), mutate(objdir, "lsda")
    print("flipped CFA byte: %s" % a)
    print("first call-site action + 1: %s" % b)
    ok = a == dict(cie=True, fde_instructions=False, lsda=True) and b == dict(cie=True, fde_instructions=True, lsda=False)
    print("control %s" % ("passes" if ok else "FAILS"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
