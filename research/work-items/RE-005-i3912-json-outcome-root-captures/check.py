"""RE-005 3912. Compare built bodies of the OutcomeDeployOperation serde_json root with 0x44bd910 (structure only)."""
import difflib
import re
import subprocess
import sys

NODE = "artifacts/node/115/hl-node"
ROOT, SIZE = 0x44bd910, 1926
PAT = re.compile(r"OutcomeDeployOperation\$GT\$11deserialize")


def norm(lines):
    out = []
    for line in lines:
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)", line)
        if not m:
            continue
        ins = m.group(2).split("#")[0].strip()
        ins = re.sub(r"<[^>]*>", "", ins)
        ins = re.sub(r"\b[0-9a-f]{5,}\b", "ADDR", ins)
        ins = re.sub(r"rip\+0x[0-9a-f]+", "rip+X", ins).strip()
        mn = ins.split()[0] if ins else ""
        if mn.startswith("j") or mn == "call":
            ins = mn + (" Q" if "[" in ins else " T")
        out.append(ins)
    return out


def objdump(*args):
    return subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", *args],
                          capture_output=True, text=True, check=True).stdout.splitlines()


def symbol(obj):
    rows = []
    for line in subprocess.run(["nm", "-S", "--defined-only", obj], capture_output=True, text=True,
                               check=True).stdout.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in "tT" and PAT.search(parts[3]):
            rows.append((int(parts[1], 16), parts[3]))
    (size, name), = rows
    return size, name


def main():
    obj, pm, *diag = sys.argv[1:]
    target = norm(objdump(f"--start-address={ROOT:#x}", f"--stop-address={ROOT + SIZE:#x}", NODE))
    raw = objdump(f"--start-address={ROOT:#x}", f"--stop-address={ROOT + SIZE:#x}", NODE)
    got = sum(1 for l in raw if "call" in l and "# 64df508" in l)
    print(f"target {ROOT:#x} {SIZE} bytes {len(target)} instructions memcpy {got} (calls via GOT 0x64df508)")
    for label, path in [("build", obj), ("diag-control", diag[0]), ("diag-captures", diag[1])]:
        size, name = symbol(path)
        lines = [l for l in objdump("-r", f"--disassemble={name}", path) if not re.match(r"\s+[0-9a-f]+: R_", l)]
        built = norm(lines)
        ratio = difflib.SequenceMatcher(None, built, target, autojunk=False).ratio()
        memcpy = sum(1 for l in objdump("-r", f"--disassemble={name}", path) if "memcpy" in l and "R_X86" in l)
        print(f"{label} {size} bytes {len(built)} instructions structural {ratio:.3f} memcpy {memcpy}")
    text = open(pm).read()
    for line in text.splitlines():
        if re.match(r"(define|declare) .*drop_in_place\$LT\$node115_alt_trading_action_deserialize..outcome.."
                    r"(OutcomeDeployOperation|RegisterTemplateArgs|UnvalidatedNamedOutcomeTemplateInstance)\$GT\$", line):
            kind = line.split()[0] + (" available_externally" if "available_externally" in line else "")
            ty = re.search(r"outcome..([A-Za-z]+)\$GT", line).group(1)
            suffix = re.search(r"17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?", line).group(0)
            params = line.split('"(', 1)[1]
            params = params[:params.find("unnamed_addr")]
            print(f"after-pm {kind} drop {ty} {suffix} captures(none)={'captures(none)' in params}")


if __name__ == "__main__":
    main()
