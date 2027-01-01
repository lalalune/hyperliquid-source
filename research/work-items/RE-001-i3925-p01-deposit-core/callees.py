"""callees.py: every call in #115 0x44ae810..0x44af2e1, with GOT slot targets (R_X86_64_RELATIVE addends, GLOB_DAT symbols) and the
registry window, if any, that covers each target. Run from the repository root."""
import bisect, json, re, subprocess
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



BIN = "artifacts/node/115/hl-node"
START, END = 0x44AE810, 0x44AF2E1
elf = ELFFile(open(BIN, "rb"))
got = {}
for sec in elf.iter_sections():
    if sec.name.startswith(".rela"):
        for r in sec.iter_relocations():
            if r["r_info_type"] == 8:
                got[r["r_offset"]] = r["r_addend"]
            elif r["r_info_type"] == 6:
                got[r["r_offset"]] = elf.get_section(sec["sh_link"]).get_symbol(r["r_info_sym"]).name
windows = []
index = json.load(open("research/byte-windows.json"), object_pairs_hook=_strict_object_pairs_263_2304)
for path in ["research/byte-windows.json"] + index.get("shards", []):
    for w in json.load(open(path), object_pairs_hook=_strict_object_pairs_263_2304).get("windows", []):
        if w.get("target") == "node115":
            windows.append((w["start"], w["end"], w["id"]))
windows.sort()
starts = [w[0] for w in windows]


def owner(a):
    i = bisect.bisect_right(starts, a) - 1
    return windows[i][2] if i >= 0 and windows[i][0] <= a < windows[i][1] else "unregistered"


out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", "--start-address=%#x" % START,
                      "--stop-address=%#x" % END, BIN], capture_output=True, text=True, check=True).stdout
for line in out.splitlines():
    m = re.match(r"\s*([0-9a-f]+):\s+call\s+(.*)", line)
    if not m:
        continue
    at, operand = int(m.group(1), 16), m.group(2)
    slot = re.search(r"\[rip\+0x[0-9a-f]+\]\s+#\s+([0-9a-f]+)", operand)
    if slot:
        s = int(slot.group(1), 16)
        if isinstance(got[s], str):
            print("%#x GOT %#x -> external %s" % (at, s, got[s]))
        else:
            print("%#x GOT %#x -> %#x %s" % (at, s, got[s], owner(got[s])))
    elif re.match(r"[0-9a-f]+ ", operand):
        t = int(operand.split()[0], 16)
        print("%#x direct %#x %s" % (at, t, owner(t)))
    else:
        print("%#x indirect %s" % (at, operand.split()[0]))
