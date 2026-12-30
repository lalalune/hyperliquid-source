"""Offline comparison for RE-001 #3906. Run from project root."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from freeze_snapshot_115 import read_va


def check(ranges, decisions):
    target = Path("artifacts/node/115/hl-node")
    data = target.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    print("RE-001 #3906 Linux x86-64 node #115", digest, "capstone", capstone.__version__)
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    frames = sp.check_output(["readelf", "-wf", target], text=True)
    print(sp.check_output(["readelf", "--version"], text=True).splitlines()[0])
    windows = json.loads(Path("research/byte-windows/dep-vendored-crates-01.json").read_text(encoding="utf-8"))["windows"]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = {}
    for start in ranges:
        row, = [w for w in windows if w["start"] == start]
        end = row["end"]
        frame = f"pc={start:016x}..{end:016x}"
        assert frames.count(frame) == 1
        body = read_va(data, start, end-start)
        src = row["source"]
        with open(src["path"], "rb") as f:
            f.seek(src["offset"])
            other = f.read(len(body))
        assert hashlib.sha256(body).hexdigest() == row["target_body_sha256"]
        assert hashlib.sha256(other).hexdigest() == src["body_sha256"]
        reloc = row["relocations"]
        fields = json.loads(Path(reloc["path"]).read_text(encoding="utf-8"))
        for key in reloc["pointer"]:
            fields = fields[key]
        mask = {i for r in fields for i in range(r["offset"], r["offset"] + r["width"])}
        diff = {i for i, (a,b) in enumerate(zip(body, other)) if a != b}
        assert diff <= mask and len(body) == len(other)
        print(frame, row["target_body_sha256"], "bytes", len(body), "raw differences", sorted(diff),
              "mask", sorted(mask), "unmasked differences", len(diff-mask))
        for i in decoder.disasm(body, start):
            insns[i.address] = (i.bytes.hex(), i.mnemonic + " " + i.op_str)
    for addr, expected in decisions.items():
        raw, decoded = insns[addr]
        print(hex(addr), raw, decoded)
        assert decoded == expected
        changed = bytearray.fromhex(raw)
        changed[-1] ^= 1
        assert all(i.mnemonic + " " + i.op_str != expected for i in decoder.disasm(changed, addr))
    print("rejected single-byte operand/instruction changes", len(decisions))


def compare(packet):
    print(sp.check_output(["rustc", "-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as temp:
        root = Path(temp)
        ref = root / "tz_info"
        shutil.copytree("src/node115-base/vendor/chrono-0.4.38/src/offset/local/tz_info", ref)
        for file in sorted(ref.glob("*.rs")):
            print(file.name, hashlib.sha256(file.read_bytes()).hexdigest())
        with (ref / "rule.rs").open("a") as f:
            f.write("\n" + (packet / "reference.rs").read_text(encoding="utf-8"))
        with (ref / "mod.rs").open("a") as f:
            f.write("\npub(crate) use rule::expected;\n")
        shutil.copy("src/node115-base/src/posix_recurrence.rs", root)
        shutil.copy(packet / "probe.rs", root)
        lib = root / "libnode115_daycount_date.rlib"
        sp.run(["rustc", "--edition=2024", "--crate-type=rlib", "--crate-name=node115_daycount_date",
                "src/node115-daycount-date/src/lib.rs", "-o", lib], check=True)
        for opt in ["0", "3"]:
            sp.run(["rustc", "--edition=2021", "-Aunused", "-C", "opt-level="+opt,
                    "--extern", f"node115_daycount_date={lib}", root/"probe.rs", "-o", root/"probe"], check=True)
            print("opt-level", opt, sp.check_output([root/"probe"], text=True).strip())


if __name__ == "__main__":
    check([0x16234e0, 0x1624650, 0x1623280], {
        0x16236cd: "call 0x1624650", 0x1623781: "call 0x1624650",
        0x1624680: "cmp edx, 0x4a", 0x1624689: "cmp edx, 0x4d",
        0x1624768: "cmp cl, 0xb", 0x1624776: "cmp cl, 4", 0x162477f: "cmp al, 7",
        0x16247b5: "cmp r15d, 0x16e", 0x162481f: "cmp eax, 0x16d",
        0x162482e: "mov edx, 0x1c20", 0x1624881: "cmp byte ptr [rcx], 0x2f",
        0x1624906: "call 0x1623280", 0x1624923: "cmp ecx, 0x14e",
        0x1624938: "cmp esi, 0x3b", 0x1624945: "cmp edi, 0x3c",
        0x162494e: "imul eax, edx, 0xe10", 0x162495b: "imul edx, ebp",
        0x1624983: "call 0x1623280", 0x1624996: "cmp edx, 0x18",
        0x16232c0: "cmp byte ptr [rcx], 0x3a", 0x1623312: "cmp byte ptr [rcx], 0x3a",
    })
    compare(Path(__file__).parent)
