"""Offline object-only RE-007 #3920 comparison. Run with python3 -I."""
import difflib
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-005-node115-clearinghouse-fold")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x2703230
SIZE = 1969
RUST = ["rustc", "--target", "x86_64-unknown-linux-gnu", "-Copt-level=3"]


def require(ok):
    if not ok:
        raise ValueError("unexpected input or fold result")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    require(sha(data) == digest)
    return data


def target():
    with NODE.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA)
        f.seek(0)
        elf = ELFFile(f)
        hdr = elf.get_section_by_name(".eh_frame_hdr")
        f.seek(hdr["sh_offset"])
        require(f.read(4) == bytes.fromhex("011b033b"))
        f.seek(hdr["sh_offset"] + 12 + 27387 * 8)
        pc, ref = struct.unpack("<ii", f.read(8))
        va = hdr["sh_addr"] + ref
        require(pc + hdr["sh_addr"] == START and va == 0x1132e90)
        eh = elf.get_section_by_name(".eh_frame")
        f.seek(eh["sh_offset"] + va - eh["sh_addr"] + 8)
        delta, size = struct.unpack("<iI", f.read(8))
        require(va + 8 + delta == START and size == SIZE)
        section = elf.get_section_by_name(".text")
        f.seek(section["sh_offset"] + START - section["sh_addr"])
        return f.read(size)


def build(tmp, source, units):
    (tmp / "probe.rs").write_text(source, encoding="utf-8")
    subprocess.run(RUST + [
        "--edition=2021", "--crate-type=lib", "-Coverflow-checks=yes",
        f"-Ccodegen-units={units}", "-Csymbol-mangling-version=v0",
        "--extern", "ev=libev.rlib", "--emit=obj", "--crate-name", "chfold",
        "probe.rs"], cwd=tmp, check=True)
    hits = []
    for obj in tmp.glob("chfold*.o"):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] and re.search("^_RINvXs4_NtNt[^_]+_5alloc3vec9into_iter.*8IntoIter.*5Order.*8Iterator4fold", sym.name):
                    section = elf.get_section(sym["st_shndx"])
                    require(sym["st_value"] == 0 and section.data_size == sym["st_size"])
                    hits.append((section.data(), relocations(elf, section)))
    body, = hits
    return body


def decode(data, base):
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(data, base))
    require(sum(i.size for i in ins) == len(data))
    return ins


def matches(a, b, key):
    seq = difflib.SequenceMatcher(None, list(map(key, a)), list(map(key, b)), autojunk=False)
    return sum(m.size for m in seq.get_matching_blocks())


def report(name, data, ref):
    ins = decode(data, 0)
    mn = matches(ref, ins, lambda i: i.mnemonic)
    ops = matches(ref, ins, lambda i: (i.mnemonic, re.sub(r"0x[0-9a-f]{5,}", "X", i.op_str)))
    moves = [hex(i.address) for i in ins if i.mnemonic == "cmovb"]
    print(name, sha(data), len(data), len(ins), mn, ops, "cmovb", moves)
    return ins, (mn, ops, len(moves))


def relocations(elf, section):
    rel = elf.get_section_by_name('.rela' + section.name)
    symbols = elf.get_section(rel['sh_link'])
    result = {}
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name or elf.get_section(sym['st_shndx']).name
        result[r['r_offset']] = (r['r_info_type'], name, r['r_addend'])
    return result


def compile_fold(prefix, tail, event, units, separate):
    if separate:
        # Move only the existing secondary fee helper out of engine.
        start = prefix.index('    #[inline(never)]\n    pub fn fee2')
        end = prefix.index('\n', prefix.index(' }', start) + 2)
        prefix = prefix[:start] + prefix[end:] + prefix[start:end]
    else:
        tail = tail.replace('total.add(fee2(', 'total.add(engine::fee2(')
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        (tmp / 'ev.rs').write_bytes(event)
        subprocess.run(RUST + ['--crate-name', 'ev', '--crate-type', 'rlib',
                               '-Cembed-bitcode=yes', 'ev.rs'], cwd=tmp, check=True)
        return build(tmp, prefix + tail, units)


def dump(ins, rel):
    for i in ins:
        print(f"{i.address:04x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    for offset, (kind, name, addend) in sorted(rel.items()):
        print(f"RELA {offset:#x} {kind} {name} {addend}")


def tags(ins):
    return [i.address for i in ins if i.mnemonic == 'cmp' and i.op_str.endswith(', 0x1a2')]


def check_target(ref):
    by = {i.address: i for i in ref}
    require(tags(ref) == [0x2703557])
    for pc, dst in [(0x270354a, 0x2c6a640), (0x2703749, 0x2d3abc0),
                    (0x2703756, 0x2775db0), (0x2703993, 0x2775db0)]:
        require((by[pc].mnemonic, by[pc].op_str) == ('call', hex(dst)))
    for pc, reg, slot in [(0x2703537, 'rdi', 0x210), (0x270373e, 'rsi', 0x218),
                          (0x270374e, 'rdi', 0x218), (0x270398b, 'rdi', 0x218)]:
        require((by[pc].mnemonic, by[pc].op_str) == ('lea', f'{reg}, [rsp + {slot:#x}]'))
    for i in ref:
        if any(lo <= i.address < hi for lo, hi in [(0x2703537, 0x270359b),
                (0x270373e, 0x270378a), (0x2703988, 0x2703998)]):
            print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')


def check_candidate(ins, rel):
    by = {i.address: (i.mnemonic, i.op_str) for i in ins}
    require(tags(ins) == [0x312])
    for pc, text in {
        0x2f7: 'lea rdi, [rsp + 0x248]', 0x30c: 'call qword ptr [rip]',
        0x312: 'cmp word ptr [rsp + 0x248], 0x1a2', 0x31c: 'jne 0x550',
        0x32c: 'mov rax, qword ptr [rsp + 0x260]',
        0x334: 'mov rcx, qword ptr [rsp + 0x288]',
        0x344: 'movzx ecx, byte ptr [rsp + 0x2a1]',
        0x359: 'mov r14, qword ptr [rsp + 0x258]',
        0x522: 'lea rbx, [rsp + 0x250]', 0x52a: 'mov rsi, rbx',
        0x530: 'call qword ptr [rip]', 0x536: 'mov rdi, rbx', 0x539: 'call 0x53e',
        0x53e: 'mov word ptr [rsp + 0x1d0], 0x1a2',
        0x727: 'lea rdi, [rsp + 0x250]', 0x72f: 'call 0x734',
    }.items():
        require(' '.join(by[pc]) == text)
    require(rel[0x30e][1].endswith('6engine6handle'))
    require(rel[0x532][1].endswith('6engine6settle'))
    require(rel[0x53a] == rel[0x730])
    kind, name, addend = rel[0x730]
    require((kind, addend) == (4, -4) and '13drop_in_placeNt' in name and '4DoneE' in name)
    require([i.address for i in ins if i.mnemonic == 'cmovb'] == [0x3ed, 0x665])


def negative_controls(body, rel):
    for label, offset in [('unwind argument', 0x72b), ('carry condition', 0x3ef),
                          ('cleanup relocation', None)]:
        data, links = bytearray(body), rel.copy()
        if offset is None:
            links[0x730] = links[0x516]  # Error drop instead of Done
        else:
            data[offset] ^= 8 if offset == 0x72b else 1
        try:
            check_candidate(decode(data, 0), links)
        except ValueError:
            print('rejected', label)
        else:
            raise ValueError('missed ' + label)


def run():
    version = subprocess.check_output(['rustc', '-V'], text=True).strip()
    print(version, 'capstone', capstone.__version__, SHA)
    require(version.startswith('rustc 1.95.0 (59807616e'))
    data = target()
    require(sha(data) == 'e8782ae4dee8174537e0b864cf701e1a5676a766fb70ff0ec19b8d595411212d')
    ref = decode(data, START)
    print('FDE 0x1132e90 [0x2703230,0x27039e1)', sha(data), len(data), len(ref))
    check_target(ref)
    src = pinned(OLD / 'src/main.rs', 'de8aa5a61d5570c1439f5445faaeb6657d05c24ac01f9b73085c921382ebd617').decode()
    ev = pinned(OLD / 'ev/src/lib.rs', 'ce79ce47d1e89a4460bc97f591cbc569dbf937e3ca4045bba3efbdeecaf96ac1')
    prefix = src[:src.index('#[global_allocator]')] + src[src.index('use std'):src.index('pub mod qtys')]
    scoped = (HERE / 'fold.rs').read_text(encoding="utf-8")
    owned = (scoped.replace('let out = match r', 'match r')
             .replace('engine::settle(&done, block)', 'Ok(engine::settle(&done, block))')
             .replace('return Err(e)', 'Err(e)').replace('};\n                Ok(out)', '}'))
    borrowed = owned.replace('Ok(done)', 'Ok(ref done)').replace('settle(&done', 'settle(done')
    print('variant sha256 bytes instructions mnemonic legacy_operands cmovb_offsets')
    for label, tail, units, separate in [
            ('baseline', borrowed, 16, False), ('owned', owned, 16, False),
            ('scope', scoped, 2, False), ('direct-ok', owned, 2, True),
            ('candidate', scoped, 2, True)]:
        body, rel = compile_fold(prefix, tail, ev, units, separate)
        ins, stats = report(label, body, ref)
        print('tag comparisons', [hex(pc) for pc in tags(ins)])
        require(stats[2] == 2)
        if label == 'baseline':
            require(sha(body) == '4089a9f1ed974c75daea19ea06950e2ac590f28a65d9635048afecce518e2166')
            require(tags(ins) == [0x324, 0x52d, 0x74f])
            require('4DoneE' in rel[0x542][1] and '6Result' in rel[0x764][1])
        if label == 'candidate':
            check_candidate(ins, rel)
            negative_controls(body, rel)
            require(sha(body) == '6dcc70340054f0dee7dcd1e2310f52114c4ce5938ddcc780708b93a4fee0e15f')
        if label in ('baseline', 'candidate'):
            dump(ins, rel)


if __name__ == '__main__':
    run()
