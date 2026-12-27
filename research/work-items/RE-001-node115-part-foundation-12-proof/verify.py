import hashlib
"""RE-001 #3906. Interpret authenticated #115 instructions with scripted imports."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
os.chdir(ROOT)
os.environ.update(CARGO_BUILD_JOBS="2", CARGO_TARGET_DIR=str(ROOT / "work/f12target"))
spec = importlib.util.spec_from_file_location(
    "provider", P.parent / "RE-001-node115-entropy-provider-emulation/verify.py")
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
x = e.x
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def poll(rig):
    ptr = rig.regs[x.RDI]
    rig.pointers_seen.append(ptr)
    e.Rig.hook_poll(rig)
    if len(rig.pointers_seen) == 1:
        rig.memory.write(ptr + 6, 2, 0x8000)
    elif len(rig.pointers_seen) == 2:
        rig.memory.write(ptr, 4, 0xfffffffd)
        rig.memory.write(ptr + 4, 2, 9)
        rig.memory.write(ptr + 6, 2, 65535)


def trace(image, terminal, patches=None):
    rig = e.Rig(image, patches)
    rig.pointers_seen = []
    rig.slots[rig.pointers[0x64e2320]] = poll
    script = {"open": [7] if terminal < 0 else [7, 19],
              "poll": [[-1, 4], [-1, 11], [-1, 12] if terminal < 0 else terminal]}
    row = e.run_case(rig, dict(name="retry", has=0, fd=e.UNINIT, len=0, race=None, script=script))
    print("patched" if patches else "ELF", terminal, row[5], row[7], row[9])
    e.need(not row[5].startswith("halt:"), row[5])
    records = re.findall(r"poll\(\{fd=(-?\d+),events=(\d+),revents=(\d+)\},1,-1\)", row[9])
    closed = re.findall(r"close\((-?\d+)\)", row[9])
    e.need(len(records) == 3 and len(closed) == 1, "poll/close count")
    if not patches:
        e.need(len(set(rig.pointers_seen)) == 1, "record moved")
        e.need({0x1771af8, 0x1771b97, 0x1771bad, 0x1771bb2,
                0x1771bc1 if terminal < 0 else 0x1771b06} <= rig.seen, "CFG")
    inputs = "/".join(",".join(r) for r in records)
    return f"TRACE {terminal} {inputs} {closed[0]} {int(row[5], 0)} {rig.memory.statics[e.FD]}"


def main():
    check_manifest()
    image = x.load_image(expected=digest)
    insns, facts = e.static_facts(image)
    print("RE-001 #3906 Linux x86-64 #115", digest, "Python", sys.version.split()[0],
          "Capstone", e.CAPSTONE)
    print(facts["fde"], facts["bytes"], facts["instructions"], facts["body_sha256"])
    caller = image.exact_fde(0x5bb9850)
    e.need(caller == (0x5bb9850, 0x5bb99ad), "caller FDE")
    site = 0x5bb987c
    at = image.offset(site)
    call = next(e.Cs(e.CS_ARCH_X86, e.CS_MODE_64).disasm(image.blob[at:at+6], site))
    slot = site + 6 + int.from_bytes(call.bytes[2:], "little", signed=True)
    e.need(call.bytes[:2] == b"\xff\x15" and slot == 0x64e22f8
           and image.relative()[slot] == e.ENTRY, "caller relocation")
    print([hex(v) for v in caller], hex(slot), "RELATIVE", hex(e.ENTRY),
          "0x64e2320", facts["slots"]["0x64e2320"])
    for i in [call, *insns]:
        if (i.address == site or 0x1771ad9 <= i.address <= 0x1771b06
                or 0x1771b7c <= i.address <= 0x1771bc1):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    target = [trace(image, t) for t in (0, 1, -1)]
    va = 0x1771b80
    e.need(image.blob[image.offset(va)] == 16, "retry LEA displacement")
    corrupt = trace(image, 0, {va: 12})
    e.need(corrupt != target[0], "missed corrupted retry pointer")
    e.need(corrupt == "TRACE 0 7,1,0/7,7,0/-3,9,65535 -3 0 19", "mutation signature")
    print("rejected 0x1771b80 10->0c", corrupt)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for profile in ([], ["--release"]):
        cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", *profile,
               "--manifest-path", "src/node115-entropy-provider/Cargo.toml",
               "--", "--nocapture", "--test-threads=1"]
        print(*cmd)
        out = subprocess.check_output(cmd, text=True)
        for line in out.splitlines():
            if "test result:" in line or line.endswith(" ... ok"):
                print(line)
        cmd = ["cargo", "+1.95.0", "run", "--offline", "--locked", *profile,
               "--manifest-path", "src/node115-entropy-provider/Cargo.toml",
               "--example", "poll_record"]
        print(*cmd)
        replay = subprocess.check_output(cmd, text=True)
        print(replay, end="")
        e.need(re.findall("TRACE .*", replay) == target, "Rust/ELF mismatch")
        scalar = re.findall("SCALAR .*", replay)
        e.need(scalar == ["SCALAR 0 7,1,0/7,1,0/7,1,0 7 0 19"]
               and scalar[0][7:] != target[0][6:], "scalar control")
    print("PASS three traces per profile and one rejected pointer mutation")


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


if __name__ == "__main__":
    main()
