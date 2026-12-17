"""Compare the harness LimitedDisplay<T>::fmt monomorphs with node 0x41ca780 / 0x41ca900 (observation only, no credit).

Usage: formatters.py <harness app binary built by verify.py --build>. Masks every rip-relative and call/jump operand field.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify as v

NODE_FORMATTERS = (0x41CA780, 0x41CA900)


def main() -> None:
    ours = v.Elf(Path(sys.argv[1]).read_bytes())
    node = v.Elf((v.ROOT / v.TARGET_REL).read_bytes())
    st = ours.elf.get_section_by_name(".symtab")
    for s in st.iter_symbols():
        if "LimitedDisplay" not in s.name or not s["st_size"]:
            continue
        code = ours.read(s["st_value"], s["st_size"])
        fields = [o["field"] for o in v.operands(code, s["st_value"])]
        for va in NODE_FORMATTERS:
            n = node.read(va, len(code))
            print("%s %d B vs node %s: masked-equal %s over %d fields" % (s.name, len(code), hex(va), v.masked(code, fields) == v.masked(n, fields), len(fields)))


if __name__ == "__main__":
    main()
