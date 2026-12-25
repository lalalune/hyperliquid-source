"""Inspect the saved ThinLTO input with LLVM's standard optimization pipelines."""
import hashlib
import json
from pathlib import Path
import re
import subprocess as sp
import sys

work = Path(sys.argv[1])
bin_dir = Path(sp.check_output(["rustc", "+1.95.0", "--print", "sysroot"],
                               text=True).strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin"
packets = json.loads((work/"evidence/links.json").read_bytes())
packet = packets["cold46"]
version = sp.check_output([bin_dir/"opt", "--version"], text=True)
print(next(line.strip() for line in version.splitlines() if "LLVM version" in line))
print("cold46", packet["links"][0]["image_sha256"])
print("costed Cargo remarks, potentially different codegen units")
for line in (work/"cold46/build.log").read_text().splitlines():
    if "ptr81drop_in_place" in line and "Withdrawals" in line and "ptr176drop_in_place" in line and "cost=" in line:
        print(line)
for i, role in enumerate(("scan", "pair")):
    obj = packet["links"][i]["map_member"]
    # rustc can shorten the beginning of a long temporary name. Match both
    # the root crate suffix and the dependency's full codegen-unit suffix.
    end = obj[obj.index(".node115_archive_block")-4:-2]+".thin-lto-after-import.bc"
    bc, = (work/"target/release/deps").glob("*"+end)
    print(role, obj, hashlib.sha256(bc.read_bytes()).hexdigest())
    for level, cold in ((2, 45), (2, 46), (3, 45)):
        args = [f"-passes=thinlto<O{level}>", f"-inline-cold-callsite-threshold={cold}",
                "-pass-remarks=inline", "-pass-remarks-missed=inline", "-S"]
        print("opt", *args)
        done = sp.run([bin_dir/"opt", *args, bc, "-o", "-"], capture_output=True, check=True, text=True)
        if i == 1:
            for line in done.stderr.splitlines():
                if ("ptr81drop_in_place" in line and "Withdrawals" in line and "cost=" in line and
                        ("ptr176drop_in_place" in line or "checked8assemble" in line)):
                    print(line)
        active = False
        for line in done.stdout.splitlines():
            if line.startswith("define "):
                active = "ptr176drop_in_place" in line and i == 1
                if i == 0 and "reader6Prefix" in line and "key" in line:
                    print(line)
            if active and (re.search(r"icmp eq i64 .* -9223372036854775808|icmp sgt i64 .* 0$", line)
                           or re.search(r"(call|invoke).*ptr81drop_in_place.*Withdrawals", line)):
                print(line)
            if line == "}":
                active = False

print("Actual Cargo post-ThinLTO definitions")
for name, packet in packets.items():
    for i in range(2):
        obj = packet["links"][i]["map_member"]
        end = obj[obj.index(".node115_archive_block")-4:-2]+".thin-lto-after-pm.bc"
        bc, = (work/"target/release/deps").glob("*"+end)
        print(name, obj, hashlib.sha256(bc.read_bytes()).hexdigest())
        ir = sp.check_output([bin_dir/"llvm-dis", bc, "-o", "-"], text=True)
        if i == 0:
            signatures = [s for s in ir.splitlines() if s.startswith("define ") and "reader6Prefix" in s and "key" in s]
            if len(signatures) != 2 or any(("sret(" in s) != (name == "key3") for s in signatures):
                raise ValueError("unexpected prefix signature")
            print(*signatures, sep="\n")
        else:
            body, = re.findall(r"^define [^\n]*ptr176drop[^\n]*BlockBody[^\n]*\n([\s\S]*?)^}", ir, re.M)
            lines = [s for s in body.splitlines() if re.search(r"icmp eq i64 .* -9223372036854775808|icmp sgt i64 .* 0$", s)]
            if len(lines) != 2 or ("icmp sgt" in lines[1]) != (name == "key3"):
                raise ValueError("unexpected option tests")
            print(*lines, sep="\n")
