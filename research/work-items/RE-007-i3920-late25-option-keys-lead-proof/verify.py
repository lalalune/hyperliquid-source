# SPDX-License-Identifier: MIT
"""RE-007 #3920. Run from repository root. Only the independent Rust probe runs."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
digest = lambda b: hashlib.sha256(b).hexdigest()
target = Path("artifacts/node/115/hl-node")
sha = digest(target.read_bytes())
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-007 #3920 node115", sha)
stream = target.open("rb")
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian and elf.elfclass == 64


def read(addr, size):
    stream.seek(next(elf.address_offsets(addr, size)))
    data = stream.read(size)
    assert len(data) == size
    return data


hdr = elf.get_section_by_name(".eh_frame_hdr")
base = hdr["sh_addr"]
data = hdr.data()
assert data[:4] == bytes([1, 27, 3, 59])
count, = struct.unpack_from("<I", data, 8)
index = {base+a: base+b for a, b in struct.iter_unpack("<ii", data[12:12+8*count])}
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
ranges = []


def fde(start, size):
    p = index[start]
    length, cie, rel, span = struct.unpack("<IIiI", read(p, 16))
    assert length >= 12 and cie and p+8+rel == start and span == size
    assert all(start+size <= lo or start >= hi for lo, hi in ranges)
    ranges.append((start, start+size))
    raw = read(start, span)
    ins = list(decoder.disasm(raw, start))
    assert sum(i.size for i in ins) == span
    print(f"FDE {start:#x}..{start+span:#x} {span} sha256={digest(raw)}")
    return raw, ins


def op(i):
    return (i.mnemonic + " " + i.op_str.replace("qword ptr ", "")).replace(" ", "")


def block(seq, pos, *expected):
    for j, want in enumerate(expected, pos):
        assert op(seq[j]) == want, (hex(seq[j].address), op(seq[j]), want)


def at(seq, addr):
    return next(j for j, i in enumerate(seq) if i.address == addr)


def branch(i, name):
    assert i.mnemonic == name
    return i.operands[0].imm


def reject(check):
    try:
        check()
    except AssertionError:
        return
    raise AssertionError("accepted corruption")


prior = Path("research/work-items/RE-007-i3926-dex-registry-l1map-option-keys")
source = (prior/"bodies.bin").read_bytes()
records = json.loads((prior/"records.json").read_text())["records"]
for rec, addr in zip(records, (0x22b2750, 0x5acab10), strict=True):
    raw, code = fde(addr, 789)
    off = rec["source_offset"]
    obj = source[off:off+789]
    assert addr == rec["start"] and digest(raw) == rec["target_body_sha256"]
    assert digest(obj) == rec["source_body_sha256"]
    mask = {r["offset"]+j for r in rec["relocations"] for j in range(r["width"])}
    diff = {j for j in range(789) if raw[j] != obj[j]}
    assert len(mask) == 32 and diff <= mask
    block(code, at(code, addr+0x14), "cmpdwordptr[rsi],2")
    block(code, at(code, addr+0x10b), "mov[rax],1", "mov[rax+8],r12")
    block(code, at(code, addr+0x170), "mov[r13+rbx-8],1", "mov[r13+rbx],rbp")
    print("source", digest(obj), f"raw_equal={789-len(diff)} nonreloc_diff=0 diff_offsets=" +
          ",".join(map(str, sorted(diff))))


def route(seq, table, entry):
    j = next(j for j, i in enumerate(seq[:20]) if op(i).startswith("learax,[rip"))
    assert seq[j].address + seq[j].size + seq[j].disp == table
    block(seq, j+1, "movsxdrcx,dwordptr[rax+rcx*4]", "addrcx,rax", "movzxr12d,bpl")
    assert any(op(i) == "jmprcx" for i in seq[j+4:j+6])
    dest = table + struct.unpack("<i", entry)[0]
    k = at(seq, dest)
    state = "rdi" if table == 0x60a78c else "r14"
    block(seq, k, f"movrax,[{state}+0x6c8]", "movrcx,rax", "negrcx")
    return k


for start, size, table, site, reader, refresh, first, out in [
    (0x2c37ee0,3294,0x60a78c,0x2c38992,0x22b2750,0x2a88380,0x2a83ef0,0x38),
    (0x5589950,3243,0x926bd0,0x558a3c7,0x5acab10,0x55883a0,0x55806e0,0x38),
    (0x558a600,3283,0x926bec,0x558b0a0,0x5acab10,0x5588670,0x5580d10,0x48),
]:
    raw, c = fde(start, size)
    k = route(c, table, read(table+24, 4))
    reject(lambda: route(c, table, read(table+20, 4)))
    ring = at(c, branch(c[k+3], "jno"))
    join = at(c, branch(c[ring-1], "jmp"))
    call = at(c, site)
    state = "rdi" if start == 0x2c37ee0 else "r14"
    assert any(op(i) == "movebp,edx" for i in c[:16])
    if state == "r14":
        assert any(op(i) == "movr14,rdi" for i in c[:16])
    else:
        assert any(op(i) == "mov[rsp+0x28],rdi" for i in c[:18])
    block(c, k+4, f"movrax,[{state}+0x6d0]")
    block(c, ring, f"movrdx,[{state}+0x6e0]", "testrdx,rdx")
    assert branch(c[ring+12], "ja") == c[join-8-int(state == "rdi")].address
    assert [i.operands[-1].imm for i in c[join-7:join] if i.mnemonic == "imul"] == [184]*3
    block(c, join-1, "movr8d,2", f"mov[rsp+{out+40:#x}],r8")
    block(c, call-2, f"leardi,[rsp+{out:#x}]", f"learsi,[rsp+{out+40:#x}]",
          f"call{reader:#x}", "cmpbpl,2")
    gate = at(c, branch(c[call+2], "jae"))
    block(c, gate, "addr12d,-3", "cmpr12d,2")
    assert any(i.mnemonic == "jae" for i in c[gate+2:gate+4])
    tag = next(j for j in range(gate, gate+30) if op(c[j]) == "cmpbpl,4")
    assert any(op(i) == f"movrbx,[rsp+{out+16:#x}]" for i in c[gate:tag])
    assert any(op(i) == f"movrax,[rsp+{out+8:#x}]" for i in c[gate:tag])
    assert any(op(i) == "shlrbx,4" for i in c[gate:tag])
    spill = 0x28 if out == 0x48 else 0x20
    ptr = "r14" if state == "rdi" else "rax"
    block(c, tag-5, "testrbx,rbx")
    assert c[tag-4].mnemonic == "je"
    block(c, tag-3, "shlrbx,4", f"mov{ptr},[rsp+{spill:#x}]", f"addrbx,{ptr}")
    assert any(op(i) == f"mov[rsp+{spill:#x}],rax" for i in c[gate:tag])
    assert c[tag+1].mnemonic == "jne"
    cur = "r14" if start == 0x2c37ee0 else "rbp"
    loop = next(j for j in range(tag, tag+10) if op(c[j]) == f"movr15,[{cur}]")
    if cur == "rbp":
        block(c, loop-2, "movrbp,rax")
    block(c, loop, f"movr15,[{cur}]", f"movr12,[{cur}+8]", "movrdx,r12", "testr15,r15")
    direct = at(c, branch(c[loop+4], "jne"))
    block(c, direct, "xorr15,1")
    flip = bytearray(c[direct].bytes)
    flip[-1] ^= 1
    reject(lambda: block(list(decoder.disasm(bytes(flip), c[direct].address)), 0, "xorr15,1"))
    send = next(j for j in range(direct, direct+16) if c[j].mnemonic == "call")
    assert not any("rdx" in [i.reg_name(reg) for reg in i.regs_access()[1]]
                   for i in c[direct:send])
    if state == "rdi":
        block(c, send-5, "movrdi,[rsp+0x28]", "movrsi,rbp")
    else:
        block(c, send-4, "movrdi,r14", "movrsi,r13")
    block(c, send-2-int(cur == "r14"), "movrcx,r15", "movr8,r12")
    block(c, send, f"call{refresh:#x}",
          f"add{cur},0x10", f"cmp{cur},rbx")
    back = next(i for i in c[send+3:send+5] if i.mnemonic == "jne")
    assert branch(back, "jne") == c[loop].address
    print(f"table={table:#x} slot6={read(table+24,4).hex()}->{c[k].address:#x} "
          f"collector={site:#x}:{c[call].bytes.hex()}->{reader:#x} out=rsp+{out:#x}")
    print(f"mode4 loop={c[loop].address:#x} xor={c[direct].bytes.hex()} "
          f"send={c[send].address:#x}:{c[send].bytes.hex()}->{refresh:#x} (key,0,key)")
    _, r = fde(refresh, 705)
    block(r, at(r, refresh+14), "movr9,r8", "movr8,rcx", "movrbx,rdx", "movr14,rsi", "movr15,rdi")
    block(r, at(r, refresh+0x3c)-1, "movrcx,rbx", f"call{first:#x}")
    block(r, at(r, refresh+0xb5), "mov[rsp+0x20],rbx", "xoreax,eax", "cmprax,[r15+0x6c8]",
          f"jno{refresh+0xfd:#x}", "movrsi,[r15+0x6d0]")
    block(r, at(r, refresh+0xe9)-1, "learcx,[rsp+0x20]", "call0x35bf460")
    block(r, at(r, refresh+0xfd), "leardi,[r15+0x6c8]", "learsi,[rsp+0x20]", "call0x4556410")
    print(f"first={first:#x} (key,0,key) recheck=+0x6c8 tree=0x35bf460 ring=0x4556410")
    # CALL pushes 8, six saves push 48, then sub rsp,0x178.
    block(r, at(r, refresh+0x1d), "mov[rsp+0x10],0", "mov[rsp],0")
    block(r, at(r, refresh+0x41), "cmpwordptr[rsp+0x20],0x1a2", f"je{refresh+0xb5:#x}")
    n, flag, outreg, counter, sat, early = {
        0x2a83ef0: (2718, "rbp", "r13", 0xab0, "rbx", 0x2a8451b),
        0x55806e0: (1575, "r14", "r15", 0x1620, "rbx", 0x5580a23),
        0x5580d10: (2761, "r15", "r13", 0xab0, "r14", 0x558136b),
    }[first]
    _, u = fde(first, n)
    block(u, 0, "pushrbp", "pushr15", "pushr14", "pushr13", "pushr12", "pushrbx", "subrsp,0x178")
    block(u, 8, f"mov{flag},r8")
    block(u, 11, f"mov{outreg},rdi", f"movrax,[rsi+{counter:#x}]", "incrax",
          f"mov{sat},0xffffffffffffffff", f"cmoverax,{sat}", f"mov[rsi+{counter:#x}],rax")
    cmpidx = next(j for j, i in enumerate(u) if op(i) == f"cmp{flag},[rsp+0x1b0]")
    spill = int(flag == "rbp")
    block(u, cmpidx-4-spill, "movrcx,[rax+0x38]", "incrcx", f"cmovercx,{sat}", "mov[rax+0x38],rcx")
    if spill:
        block(u, cmpidx-1, "mov[rsp+0x28],rbp")
    block(u, cmpidx+2, "cmp[rsp+0x28],0" if spill else f"test{flag},{flag}", f"je{early:#x}")
    payload = cmpidx+4+spill
    assert branch(u[cmpidx+1], "jne") == u[payload+2].address
    assert op(u[payload]).endswith(",[rsp+0x1b8]") and branch(u[payload+1], "je") == early
    ret = at(u, early)
    block(u, ret, f"mov[{outreg}+8],0", f"movwordptr[{outreg}],0x1a2")
    assert u[ret+9+spill].mnemonic == "ret"
    # Reverse the short-circuit condition without changing its destination.
    edge = u[cmpidx+3]
    bad = bytearray(edge.bytes)
    assert bad[:2] == bytes([15, 132])
    bad[1] ^= 1
    reject(lambda: block(list(decoder.disasm(bytes(bad), edge.address)), 0, f"je{early:#x}"))
    assert all(i.mnemonic != "push" for i in u[7:cmpidx])
    assert not any(i.mnemonic.startswith("j") for i in u[:cmpidx])
    assert not any(i.mnemonic.startswith("j") for i in r[:at(r, refresh+0x41)])
    print("counter=" + b"".join(i.bytes for i in u[12:17]).hex(),
          "tag_gate=" + b"".join(i.bytes for i in u[cmpidx:cmpidx+4]).hex(),
          "return=" + b"".join(i.bytes for i in u[ret:ret+2]).hex())
    print(f"saturating increments state+{counter:#x}, row+0x38; zero pair "
          f"{u[cmpidx].address:#x}->{early:#x} tag=0x1a2 bypass={u[payload].address:#x}")
print("controls rejected: 3 slot5 substitutions, 3 xor immediate flips, 3 inverted zero branches")

# Native, independently authored probe against both implementation modules.
probe = """
#![allow(dead_code)]
use std::hint::black_box;
#[path="src/node115-dex-registry-l1map-option-keys/l/src/l1map.rs"] mod l1map;
#[path="src/node115-dex-registry-l1map-option-keys/l/src/keys.rs"] mod keys;
use keys::{keys, Value176};
use l1map::L1Map;
use std::collections::{BTreeMap, VecDeque};

// Restricted to the observed first-update prefix. Helpers must return normally.
fn prefix(a: u64, b: u64, left: (u64, u64), right: (u64, u64)) -> (u64, u64, Option<u16>) {
    let early = left.0 == right.0 && (left.0 == 0 || left.1 == right.1);
    (a.saturating_add(1), b.saturating_add(1), early.then_some(0x1a2))
}

fn check(map: L1Map<u64, Value176>, expected: &[u64]) {
    let snapshot = keys(&map);
    drop(map);
    assert_eq!(snapshot.len(), expected.len());
    for (row, &key) in snapshot.into_iter().zip(expected) {
        let payload = row.unwrap();
        let flag = u64::from(row.is_some()) ^ 1;
        assert_eq!((payload, flag, payload), (key, 0, key));
        // Opposite payload poisons the unused stack word.
        assert_eq!(prefix(0, u64::MAX, (flag, payload), (0, !key)), (1, u64::MAX, Some(0x1a2)));
    }
}

fn main() {
    assert_eq!(std::mem::size_of::<(u64, Value176)>(), 184);
    assert_eq!(std::mem::size_of::<Option<u64>>(), 16);
    assert_eq!(prefix(u64::MAX, 8, (1, 9), (0, 9)), (u64::MAX, 9, None));
    assert_eq!(prefix(4, 0, (1, 9), (1, 8)), (5, 1, None));
    assert_eq!(prefix(4, 0, (1, 9), (1, 9)), (5, 1, Some(0x1a2)));
    check(L1Map::Ring(VecDeque::new()), &[]);
    check(L1Map::Tree(BTreeMap::new()), &[]);
    let mut q = VecDeque::with_capacity(4);
    for k in [1, 2, 3, 7] { q.push_back((k, Value176([!k; 22]))); }
    for _ in 0..3 { q.pop_front(); }
    for k in [9, 15, u64::MAX] { q.push_back((k, Value176([!k; 22]))); }
    assert!(!q.as_slices().1.is_empty());
    check(L1Map::Ring(q), &[7, 9, 15, u64::MAX]);
    let mut t = BTreeMap::new();
    for k in (0..33u64).rev() { t.insert(k, Value176([!k; 22])); }
    check(L1Map::Tree(t), &(0..33).collect::<Vec<_>>());
    println!("Rust keys: empty ring/tree, wrapped ring 4, tree 33, owned snapshot OK; prefix saturation and tag/payload cases OK");
}
"""
scratch = Path(__file__).resolve().parents[3]/"work"
with tempfile.TemporaryDirectory(dir=scratch) as tmp:
    env = dict(os.environ, TMPDIR=tmp)
    exe = Path(tmp)/"probe"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-", "-o", str(exe)],
                   input=probe, text=True, env=env, check=True)
    print(subprocess.check_output([exe], text=True, env=env).strip())
