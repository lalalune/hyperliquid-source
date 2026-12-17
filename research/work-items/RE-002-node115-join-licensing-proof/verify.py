"""RE-002 #3929. Static join from fork future constructors to versioned imports."""
import hashlib
import io
import struct
from functools import cache
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# constructor, up_ref, return LEA, poll, initial path prefix, resume path, BIO path
ROWS = [
    (0x15d0660, 0x15d0885, 0x15d08ff, 0x15d09e0,
     [0x15d0cb9], [0x15d0fc3, 0x14cdfeb],
     [0x15d1715, 0x14fb566, 0x14ce279, 0x14e2e7e]),
    (0x16d7df0, 0x16d8159, 0x16d81e3, 0x16d82c0,
     [0x16d84f0, 0x16fcf77], [0x16d8711, 0x17060f1, 0x1725b54, 0x16d5335],
     [0x1725770, 0x175d546, 0x16d55a9, 0x17427de]),
    (0x294f1a0, 0x294f3c5, 0x294f43f, 0x294f520,
     [0x294f758, 0x229bbf8], [0x294f9d6, 0x2331af2, 0x2631ab2, 0x2330166],
     [0x26317f5, 0x2cd83f6, 0x2330299, 0x2a0d140]),
]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def rip(i):
    mem = i.operands[-1].mem
    require(mem.base == cs.x86.X86_REG_RIP, "non-RIP address")
    return i.address + i.size + mem.disp


def verify(data, log):
    elf = ELFFile(io.BytesIO(data))
    sec = elf.get_section_by_name
    dwarf = elf.get_dwarf_info()
    s = dwarf.eh_frame_sec
    frames = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, True)
    hdr = sec(".eh_frame_hdr")
    h = hdr.data()
    base = hdr["sh_addr"]
    require(h[:4] == bytes.fromhex("011b033b"), "header encoding")
    index = {base+a: base+b for a, b in struct.iter_unpack("<ii", h[12:])}
    rela = sec(".rela.dyn")
    rel = {va: (info, add, rela["sh_offset"]+24*j)
           for j, (va, info, add) in enumerate(struct.iter_unpack("<QQq", rela.data()))}
    versions = {aux["vna_other"]: (lib.name, aux.name)
                for lib, items in sec(".gnu.version_r").iter_versions() for aux in items}
    needed = {tag.needed for tag in sec(".dynamic").iter_tags("DT_NEEDED")}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def read(va, n, section):
        s = sec(section)
        off = va - s["sh_addr"]
        require(0 <= off <= s["sh_size"]-n, section)
        pos = s["sh_offset"] + off
        return data[pos:pos+n]

    def relative(slot):
        info, add, _ = rel[slot]
        require(info == 8, "relative relocation")
        return add

    @cache
    def body(start):
        fde = frames._parse_entry_at(index[start]-s.address)
        require(fde["initial_location"] == start, "FDE start")
        n = fde["address_range"]
        ins = {i.address: i for i in md.disasm(read(start, n, ".text"), start)}
        require(sum(i.size for i in ins.values()) == n, "incomplete decode")
        log(f"FDE {index[start]:x} [{start:x},{start+n:x})")
        return ins

    @cache
    def reachable(start):
        ins = body(start)
        tables = {}
        if start in roots:
            seq = list(ins.values())
            for j, i in enumerate(seq):
                if i.mnemonic != "jmp" or i.op_str != "rax":
                    continue
                lea, load, add = seq[j-3:j]
                require(lea.mnemonic == "lea" and lea.op_str.startswith("rcx, ")
                        and load.mnemonic == "movsxd" and load.op_str == "rax, dword ptr [rcx + rax*4]"
                        and add.mnemonic == "add" and add.op_str == "rax, rcx", "dispatch")
                table = rip(lea)
                count = (5, 4, 5)[len(tables)]
                dest = [table+x for x in struct.unpack(f"<{count}i", read(table, 4*count, ".rodata"))]
                require(all(t in ins for t in dest), "table target")
                tables[i.address] = dest
                log(f"dispatch {i.address:x} table {table:x}", *map(hex, dest))
            require(len(tables) == 3, "switch count")
        todo, seen = [start], set()
        while todo:
            pc = todo.pop()
            if pc in seen or pc not in ins:
                continue
            seen.add(pc)
            i = ins[pc]
            if i.group(cs.CS_GRP_JUMP):
                if i.operands[0].type == cs.CS_OP_IMM:
                    todo.append(i.operands[0].imm)
                todo.extend(tables.get(pc, []))
            if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
                todo.append(pc+i.size)
        return seen

    def path(start, sites, name):
        for pc in sites:
            require(pc in reachable(start), f"unreached {pc:x}")
            i = body(start)[pc]
            require(i.mnemonic in ("call", "jmp"), "edge")
            if i.operands[0].type == cs.CS_OP_IMM:
                target = i.operands[0].imm
            else:
                slot = rip(i)
                info, target, _ = rel[slot]
                if info != 8:
                    require(info & 0xffffffff == 6 and pc == sites[-1], "GLOB_DAT")
                    sym = info >> 32
                    obj = sec(".dynsym").get_symbol(sym)
                    lib, version = versions[sec(".gnu.version").get_symbol(sym)["ndx"]]
                    expected = {"BIO_new": "libcrypto.so.3", "memcpy": "libc.so.6"}.get(name, "libssl.so.3")
                    abi = "GLIBC_2.14" if name == "memcpy" else "OPENSSL_3.0.0"
                    require(obj.name == name and obj["st_shndx"] == "SHN_UNDEF"
                            and lib == expected and lib in needed and version == abi,
                            "import binding")
                    log(f"{pc:x} {i.bytes.hex()} [{slot:x}] {name}@{version} {lib}")
                    return start
            log(f"{pc:x} {i.bytes.hex()} -> {target:x}")
            start = target
        raise ValueError("missing import")

    def location(start, suffix, line, col=None, linear=False):
        for pc in sorted(body(start) if linear else reachable(start)):
            i = body(start)[pc]
            if i.mnemonic != "lea" or i.operands[-1].mem.base != cs.x86.X86_REG_RIP:
                continue
            slot = rip(i)
            if slot not in rel or rel[slot][0] != 8:
                continue
            ptr = relative(slot)
            if not 0x63f3c20 <= slot < 0x64df000:
                continue
            _, n, l, c = struct.unpack("<QQII", read(slot, 24, ".data.rel.ro"))
            if l == line and (col is None or c == col) and n < 256:
                if read(ptr, n, ".rodata").endswith(suffix.encode()):
                    log(f"Location {pc:x} -> {slot:x} -> {ptr:x} {suffix}:{l}:{c}")
                    return
        raise ValueError(suffix)

    roots = {row[3] for row in ROWS}
    for j, (ctor, up, site, poll, prefix, resume, bio) in enumerate(ROWS):
        path(ctor, [up], "SSL_CTX_up_ref")
        lea = body(ctor)[site]
        require(site in reachable(ctor) and lea.mnemonic == "lea"
                and lea.op_str.startswith("rdx, "), "constructor")
        vt = rip(lea)
        require(struct.unpack("<QQ", read(vt+8, 16, ".data.rel.ro")) == (296, 8)
                and relative(vt) in index and relative(vt+24) == poll, "poll binding")
        log(f"return {site:x} vtable {vt:x} drop {relative(vt):x} size 296 align 8 poll {poll:x}")
        # Follow the successful allocation fallthrough through the copy and return.
        seq = [i for pc, i in body(ctor).items() if up <= pc < site]
        stack = (0x58, 0x68, 0x58)[j]
        inner = rip(seq[4])
        target = relative(inner+24)
        require(target == (0x159d600, 0x17457f0, 0x2a64e20)[j]
                and struct.unpack("<QQ", read(inner+8, 16, ".data.rel.ro")) == (3744, 8),
                "inner binding")
        def op(i):
            return i.mnemonic + " " + i.op_str

        require(seq[4].mnemonic == "lea" and seq[4].op_str.startswith("rdx, ")
                and op(seq[5]) == f"mov qword ptr [rsp + {stack+48:#x}], rdx"
                and op(seq[-10]) == f"mov byte ptr [rsp + {stack+57:#x}], 0"
                and [op(i) for i in seq[-5:-1]] == [
                    "mov r14, rax", f"lea rsi, [rsp + {stack:#x}]",
                    "mov edx, 0x128", "mov rdi, rax"], "copy layout")
        path(ctor, [seq[-1].address], "memcpy")
        tail = [i for pc, i in body(ctor).items() if pc > site]
        require(op(tail[0]) == "mov rax, r14" and tail[1].mnemonic == "add"
                and all(i.mnemonic == "pop" for i in tail[2:8])
                and tail[8].mnemonic == "ret", "return pair")
        # Outer state zero selects the first relative jump-table entry.
        outer = list(body(poll).values())
        switch = next(k for k, i in enumerate(outer) if op(i) == "jmp rax")
        table = rip(outer[switch-3])
        state0 = table + struct.unpack("<i", read(table, 4, ".rodata"))[0]
        require(state0 == outer[switch+1].address
                and op(outer[switch-4]) == "movzx eax, byte ptr [rsi + 0x39]"
                and op(outer[switch+3]) == "mov rax, qword ptr [rbx + 0x30]"
                and op(outer[switch+5]) == "mov qword ptr [rbx + 0x48], rax",
                "initial poll")
        pc = outer[switch+6].operands[0].imm
        call = body(poll)[pc]
        for _ in range(2):
            require(call.mnemonic in ("lea", "mov") and not call.op_str.startswith("rax"),
                    "poll arguments")
            call = body(poll)[call.address+call.size]
        require(op(call) == "call qword ptr [rax + 0x18]", "poll slot")
        log(f"inner {seq[4].address:x} -> {inner:x} +0x30 state0 {state0:x} call {call.address:x} -> {target:x}")
        for file, line in (("dns", 121), ("http", 280)):
            location(target, f"z_forks/hyper-fork/src/client/connect/{file}.rs", line, linear=True)
        if j == 0:
            mutations = [(rel[vt+24][2]+16, ROWS[1][3], "poll binding"),
                         (rel[inner+24][2]+16, 0x17457f0, "inner binding")]
        location(poll, "z_forks/hyper-tls-fork/src/client.rs", 127, 19)
        location(poll, "z_vendor/tokio-native-tls/src/lib.rs", 310)
        new = [0x15d1678, 0x17256d8, 0x2631758][j]
        path(poll, prefix+[new, 0x5bab6e6], "SSL_new")
        path(poll, prefix+bio, "BIO_new")
        connect = [0x14ce2a8, 0x16d55d8, 0x23302c8][j]
        owner = path(poll, prefix+bio[:2]+[connect], "SSL_connect")
        location(owner, "z_vendor/openssl/src/ssl/mod.rs", 4054)
        path(poll, resume, "SSL_do_handshake")
    log("unique decoded FDEs", body.cache_info().currsize)
    return mutations


if __name__ == "__main__":
    data = Path("artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "digest")
    print("RE-002 #3929 node #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    for offset, alternate, check in verify(data, print):
        bad = bytearray(data)
        struct.pack_into("<Q", bad, offset, alternate)
        try:
            verify(bad, lambda *args: None)
        except ValueError as exc:
            require(str(exc) == check, "unexpected rejection")
            print(f"PASS RELA file {offset:x} redirected to {alternate:x} rejected by {exc}")
        else:
            raise ValueError("redirect accepted")
