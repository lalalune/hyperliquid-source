"""Offline x86-64 peer witness for the two ext imports. Run from repository root."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
parent = 0x3c0de20
helpers = (0x3c479c0, 0x3bf4b00, 0x3c0c8b0)
# FDE -> fill base, result, meta, clearinghouse, user, context, flag, fourth settlement input
peers = {
    0x23f0a80: (0x2b0, 0xcb0, 0x238, 0x48, 0xf00, 0x38, 0xb9a, 0x228),
    0x5905cf0: (0x240, 0x820, 0x1e8, 0x90, 0xa70, 0x18, 0xb9a, 0x1d0),
    0x590da50: (0x240, 0x820, 0x1e8, 0x90, 0xa70, 0x18, 0x170a, 0x1d0),
}
target = open("artifacts/node/115/hl-node", "rb")
assert hashlib.sha256(target.read()).hexdigest() == digest
elf = ELFFile(target)
print("node115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")
frames = eh.data()
got = elf.get_section_by_name(".got")
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
bodies = {}
for line in open("work/index/node-115-fde.tsv"):
    fields = line.split()
    if not fields[0].startswith("0x"):
        continue
    start = int(fields[0], 16)
    if start not in (*peers, *helpers, parent):
        continue
    pos = int(fields[4], 16) - eh["sh_addr"]
    length, back, rel, size = struct.unpack_from("<IIiI", frames, pos)
    cie = pos + 4 - back
    # Both CIEs specify DW_EH_PE_pcrel | DW_EH_PE_sdata4 for R.
    assert frames[cie+4:cie+17].startswith((
        bytes.fromhex("00000000017a5200017810011b"),
        bytes.fromhex("00000000017a504c5200017810")))
    if frames[cie+10] == ord("P"):
        assert frames[cie+17] == 7 and frames[cie+23] == 0x1b
    assert 12 <= length <= len(frames)-pos-4
    assert eh["sh_addr"] + pos + 8 + rel == start
    assert start + size == int(fields[1], 16)
    target.seek(text["sh_offset"] + start - text["sh_addr"])
    bodies[start] = target.read(size)
    print(f"FDE {start:#x}..{start+size:#x} size={size}")

entries = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
slots = {s: dest for s, kind, dest in entries if kind == 8 and dest in helpers
         and got["sh_addr"] <= s < got["sh_addr"] + got["sh_size"]}
assert sorted(slots.values()) == sorted(helpers)


def stack(offset):
    return f"[rsp + {offset:#x}]"


def peer(start, layout):
    fill, out, meta, sc, user, ctx, flag, fourth = layout
    body = bodies[start]
    ins = list(decoder.disasm(body, start))
    assert sum(x.size for x in ins) == len(body)
    by_pc = {x.address: x for x in ins}
    calls = {}
    for i, x in enumerate(ins):
        if x.bytes[:2] == b"\xff\x15":
            slot = x.address + x.size + struct.unpack_from("<i", x.bytes, 2)[0]
            if slot in slots:
                calls[i] = slot
    (i,) = [k for k in calls if slots[calls[k]] == helpers[0]]
    indices = (i, i+7, i+15)
    assert tuple(slots[calls[k]] for k in indices) == helpers
    fail = int(ins[i+2].op_str, 16)
    assert fail in by_pc and fail > ins[i+15].address
    expected = [
        f"mov r8, qword ptr {stack(fill+0x250)}",
        f"mov rdx, qword ptr {stack(fill+0x258)}",
        f"movzx ecx, byte ptr {stack(fill+0x284)}",
        f"mov r9, qword ptr {stack(fill+0x260)}", "xor ecx, 1",
        f"lea rdi, {stack(out)}", f"mov rsi, qword ptr {stack(meta)}", "call",
        f"cmp dword ptr {stack(out+8)}, 1", f"jne {fail:#x}",
        f"mov rdx, qword ptr {stack(out)}", f"mov rcx, qword ptr {stack(out+16)}",
        f"mov rdi, qword ptr {stack(sc)}", f"lea rsi, {stack(user)}", "call",
        "test al, al", f"je {fail:#x}", f"mov rax, qword ptr {stack(ctx)}",
        f"movzx esi, byte ptr [rax + {flag:#x}]", f"mov rdi, qword ptr {stack(sc)}",
        f"lea rdx, {stack(fill)}", f"mov rcx, qword ptr {stack(fourth)}",
        "call",
    ]
    for n, want in enumerate(expected, i-7):
        x = ins[n]
        actual = x.mnemonic if n in indices else f"{x.mnemonic} {x.op_str}"
        assert actual == want, (hex(x.address), actual, want)
    print(f"peer {start:#x} fill=rsp+{fill:#x} result=rsp+{out:#x} flag=+{flag:#x}",
          " ".join(f"{ins[k].address:#x}->{calls[k]:#x}->{slots[calls[k]]:#x}" for k in indices),
          f"jne/je->{fail:#x}")
    return tuple(calls[k] for k in indices[:2])


(witness,) = {peer(a, layout) for a, layout in peers.items()}
imports = ("_ZN3ext14spot_token_wei17h", "_ZN3ext15spot_hold_raise17h")
bindings = dict(zip(imports, witness))
print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--offline", "--locked",
                    "--release", "-j2", "--manifest-path", "src/node115-risk-spot-try-hold/Cargo.toml",
                    "--target-dir", tmp, "--bin", "spot_try_hold", "--", "--emit=obj"], check=True)
    (obj,) = Path(tmp).glob("release/deps/spot_try_hold-*.o")
    with obj.open("rb") as f:
        built = ELFFile(f)
        (section,) = [s for s in built.iter_sections()
                      if s.name.startswith(".rela.text._ZN13spot_try_hold13spot_try_hold17h")]
        code = built.get_section(section["sh_info"]).data()
        symbols = built.get_section(section["sh_link"])
        records = section.data()
        names = {idx: sym.name for idx, sym in enumerate(symbols.iter_symbols())}

reference = bodies[parent]
assert len(code) == len(reference) == 118
print("object", code.hex())
diff = {n for n, (x, y) in enumerate(zip(code, reference)) if x != y}
print("raw differences", sorted(diff))


def check(data, report=False):
    fields = set()
    used = set()
    for offset, info, addend in struct.iter_unpack("<QQq", data):
        assert info & 0xffffffff == 9 and code[offset-2:offset] == b"\xff\x15"
        name = names[info >> 32]
        (key,) = [k for k in imports if name.startswith(k)]
        used.add(key)
        # Evaluate GOTPCREL at the field VA. Never write to either code image.
        predicted = bindings[key] + addend - (parent + offset)
        observed, = struct.unpack_from("<i", reference, offset)
        if report:
            print(f"+{offset:#x} R_X86_64_GOTPCREL {name} A={addend} "
                  f"predicted={predicted:#x} observed={observed:#x}")
        if predicted != observed:
            raise ValueError("displacement mismatch")
        fields.update(range(offset, offset+4))
    assert used == set(imports) and len(fields) == 8 and diff == fields


check(records, True)
bad = bytearray(records)
struct.pack_into("<q", bad, 16, -3)
for label, damaged in [("first addend -3", bad),
                       ("swapped symbol indices", records[:8]+records[32:40]+records[16:32]
                        + records[8:16]+records[40:])]:
    try:
        check(damaged)
    except ValueError as exc:
        print("rejected", label, exc)
    else:
        raise AssertionError(label)
print("110/118 raw equal, 8/8 field bytes explained by peer placement")
