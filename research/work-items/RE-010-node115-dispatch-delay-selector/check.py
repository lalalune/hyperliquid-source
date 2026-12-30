"""RE-010. Recheck #115's delay selector from unmodified compiler sections."""
import io
import json
from pathlib import Path
import struct
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / 'RE-010-node115-action-delay-seconds'
sys.path[:0] = [str(SOURCE), str(ROOT / 'tools')]
import verify as delay
import unwind_compare_115 as unwind
from byte_progress import compare, digest, require

START = 0x36c3030
END = 0x36c30f0
SLOT = 0x64e7e98
PREFLIGHT = 0x3becda0
CALL = 0x3bece9c
BINDINGS = [(0x17, 2, 0x79ae40), (0x69, 9, 0x64e8e10),
            (0x8d, 9, 0x64e8e18), (0xb7, 9, 0x64e8e20)]


def read(image, va, length):
    start = image.offset(va)
    return image.blob[start:start+length]


def callers(image):
    edges = []
    require(image.relative()[SLOT] == PREFLIGHT, "wrapped call slot")
    for start, site in [(0x2c69220, 0x2c69416), (0x55f4760, 0x55f495c),
                        (0x55f4d60, 0x55f4f56), (PREFLIGHT, CALL)]:
        direct = site == CALL
        opcode = b'\xe8' if direct else b'\xff\x15'
        code = read(image, site, len(opcode)+4)
        lo, hi = image.exact_fde(start)
        require(lo <= site and site+len(code) <= hi and code.startswith(opcode), "caller")
        dest = site+len(code)+int.from_bytes(code[-4:], "little", signed=True)
        require(dest == (START if direct else SLOT), "call operand")
        edges.append(dict(fde=[lo, hi], site=site, raw=code.hex(), operand=dest,
                          destination=dest if direct else image.relative()[dest]))
    return edges


def compile_once(image):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        raw = delay.build(Path(tmp))
    # The old comparator decodes all local switch addends and GOT slots.
    for name, value in delay.inspect(image, raw).items():
        require((SOURCE / name).read_bytes() == value.encode(), name)
    elf = ELFFile(io.BytesIO(raw))
    sym, = [s for s in elf.get_section_by_name('.symtab').iter_symbols()
            if s.name.startswith('_ZN3sec7seconds') and s['st_info']['type'] == 'STT_FUNC']
    index = sym['st_shndx']
    section = elf.get_section(index)
    require(sym['st_value'] == 0 and sym['st_size'] == END-START == section.data_size,
            "compiler function extent")
    require(section.name == '.text.'+sym.name, "function section")
    frame = unwind.Object(raw).frame(index, 0)
    return digest(raw), section.data(), frame


def operands(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    fields, starts = [], []
    for ins in md.disasm(code, START):
        starts.append(ins.address)
        for operand in ins.operands:
            if operand.type == capstone.x86.X86_OP_MEM and operand.mem.base == capstone.x86.X86_REG_RIP:
                require(ins.disp_size == 4 and ins.disp_offset+4 == len(ins.bytes), "disp32")
                fields.append((ins.address+ins.disp_offset-START, {'lea': 2, 'call': 9}[ins.mnemonic]))
    require(ins.address+ins.size == END, "decoded extent")
    return fields, starts


def validate(target, source, rel, switches):
    require(len(target) == len(source) == END-START, "comparison extent")
    for (offset, kind, dest), row in zip(BINDINGS, rel, strict=True):
        require((row['offset'], row['kind'], row['addend']) == (offset, kind, -4), "ELF field")
        require(source[offset:offset+4] == bytes(4), "untouched compiler placeholder")
        delta, = struct.unpack_from('<i', target, offset)
        require(START+offset+4+delta == dest, "resolved destination")
    metric = compare(source, target, rel)
    require(metric['relocation_qualified'], "instruction mismatch")
    fields, starts = operands(target)
    require((fields, starts) == operands(source), "compiler instruction boundaries")
    require(fields == [(off, kind) for off, kind, _ in BINDINGS], "operand positions")
    for pos, (delta, row) in enumerate(zip(struct.unpack('<92i', switches),
                                           RECORD['table_relocations'], strict=True)):
        dest = 0x79ae40+delta
        require(row['kind'] == 2 and row['offset'] == pos*4 and dest in starts
                and dest == START + row['addend'] - pos*4, "switch edge")
    return metric


def flipped(data, index):
    return data[:index]+bytes([data[index] ^ 1])+data[index+1:]


def controls(target, source, rel, table):
    count = 0
    for data, index in [(target, i) for i in range(len(target))] + [(table, 4*i) for i in range(92)]:
        try:
            if data is table:
                validate(target, source, rel, flipped(table, index))
            else:
                validate(flipped(target, index), source, rel, table)
        except ValueError:
            count += 1
        else:
            raise ValueError(f"missed change at {index}")
    return count


def frame_data(f):
    return dict(cie=f['cie'].hex(), cfa=f['cfa'].hex(), personality=f['personality'],
                lsda=(f['lsda'] or b'').hex(), size=f['range'])


def run():
    image = delay.model.load_image(expected=delay.TARGET)
    require(image.exact_fde(START) == (START, END), "target FDE")
    edges = callers(image)
    first = compile_once(image)
    require(first == compile_once(image), "independent object builds")
    sha, body, frame = first
    require(bytes.fromhex((SOURCE/'rebuilt.hex').read_text(encoding="utf-8"))[80:] == body, "source capture")
    require((RECORD['start'], RECORD['end'], RECORD['source_offset']) == (START, END, 80), "source range")
    original = unwind.load_target().frame(START)
    require(unwind.cause(frame, original) == "equal", "unwind")
    code = read(image, START, END-START)
    table = read(image, 0x79ae40, 92*4)
    rel = RECORD['relocations']
    metric = validate(code, body, rel, table)
    mutations = controls(code, body, rel, table)
    print("RE-010 node115", delay.TARGET)
    print("two untouched objects", sha)
    print("caller sites", *(hex(e['site']) for e in edges))
    print("selector", hex(START), hex(END), "relocations", len(rel), "table cells", 92)
    print("unwind equal, mutations rejected", mutations)
    print(metric)
    inputs = [SOURCE/n for n in ('dispatch.rs', 'helpers.rs', 'verify.py', 'probes.py',
                                 'rebuilt.hex', 'records.json')]
    inputs += [ROOT/'src/action-wire/src'/n for n in ('delay.rs', 'delay/seconds.rs', 'variants.rs')]
    record = dict(target=delay.TARGET, start=START, end=END, object_sha256=sha,
                  target_sha256=digest(code), source_sha256=digest(body), callers=edges,
                  relocations=rel, switches=table.hex(), comparison=metric, mutations=mutations,
                  frames=[frame_data(original), frame_data(frame)],
                  inputs={str(f.relative_to(ROOT)):digest(f.read_bytes()) for f in inputs})
    path = HERE/'evidence.json'
    rendered = json.dumps(record, indent=2)+'\n'
    if sys.argv[1:] == ['--write']:
        path.write_text(rendered, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == rendered, "evidence drift")


RECORD = json.loads((SOURCE/'records.json').read_bytes())['records'][1]
if __name__ == '__main__':
    run()
