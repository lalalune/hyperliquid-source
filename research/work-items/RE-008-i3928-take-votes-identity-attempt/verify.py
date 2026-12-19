"""RE-008 #3928: time-boxed byte-identity attempt on the #115 vote drain 0x3676a30 (514 B).

Rebuilds 43 source variants (39 control-flow forms, 4 row types) of the take_votes probe of
RE-008-staking-take-votes-3676a30 with the same rustc 1.95.0 ThinLTO flags and records, for each,
the object size, stack frame, the stack slots
of the row copy, the saved vote map and the dying-iterator handle, and the bytes equal to #115
outside relocation fields. Also checks the target facts the variants are measured against.

  verify.py           rebuild every variant and compare with variants.json
  verify.py --static  check the target facts and the recorded file digests only (no rustc)
  verify.py --write   rebuild and rewrite variants.json
"""
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PRIOR = Path('research/work-items/RE-008-staking-take-votes-3676a30')
BASE_REV = '59acb350b5'
BASE_SHA = '92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2'
DRAIN, SIZE = 0x3676a30, 514

FN_OLD = """#[unsafe(no_mangle)]
pub fn take_votes(t: &mut Tracker, k: &Address) -> Option<Votes> {
    let row = t.targets.remove(k)?;
    let mut bucket = row.0;
    let (votes, _) = bucket.remove(&())?;
    Some(votes)
}"""
BODY_OLD = """    let row = t.targets.remove(k)?;
    let mut bucket = row.0;
    let (votes, _) = bucket.remove(&())?;
    Some(votes)"""
TAIL = """
    let (votes, _) = bucket.remove(&())?;
    Some(votes)"""
HEAD = "#[unsafe(no_mangle)]\npub fn take_votes(t: &mut Tracker, k: &Address) -> Option<Votes> {\n"

# name -> replacement of the take_votes body (or of the whole function for the helper forms).
BODIES = {
    'p0': BODY_OLD,
    'p1': "    let mut bucket = t.targets.remove(k)?.0;" + TAIL,
    'p2': "    let (votes, _) = t.targets.remove(k)?.0.remove(&())?;\n    Some(votes)",
    'p3': "    let mut bucket = match t.targets.remove(k) { Some(r) => r.0, None => return None };" + TAIL,
    'p4': "    let mut bucket = t.targets.remove(k)?.0;\n    bucket.remove(&()).map(|(votes, _)| votes)",
    'p5': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n    bucket.remove(&()).map(|info| info.0)",
    'q1': "    let mut bucket = { let row = t.targets.remove(k)?; row.0 };" + TAIL,
    'q2': "    let mut bucket;\n    { let row = t.targets.remove(k)?; bucket = row.0; }" + TAIL,
    'q3': "    let Some(row) = t.targets.remove(k) else { return None };\n    let mut bucket = row.0;" + TAIL,
    'q4': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n    let info = bucket.remove(&())?;\n    Some(info.0)",
    'q5': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n    let (votes, _) = bucket.remove(&())?;\n"
          "    drop(bucket);\n    Some(votes)",
    'r1': "    let (mut bucket, _n) = t.targets.remove(k)?;" + TAIL,
    'r2': "    t.targets.remove(k).and_then(|(mut b, _)| b.remove(&()).map(|(v, _)| v))",
    'r3': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n    let (votes, _set) = bucket.remove(&())?;\n"
          "    Some(votes)",
    'r4': "    let mut row = t.targets.remove(k)?;\n    let (votes, _) = row.0.remove(&())?;\n    Some(votes)",
    'r5': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n    let votes = bucket.remove(&())?.0;\n"
          "    Some(votes)",
    'r6': "    let row = t.targets.remove(k);\n    let mut bucket = row?.0;" + TAIL,
    's1': "    let row = t.targets.remove(k)?;\n    let (mut bucket, _) = row;" + TAIL,
    's2': "    let row = t.targets.remove(k)?;\n    let (mut bucket, _n) = row;" + TAIL,
    's4': "    let row = t.targets.remove(k)?;\n    let mut bucket = std::convert::identity(row).0;" + TAIL,
    's5': "    let mut bucket = t.targets.remove(k).map(|r| r.0)?;" + TAIL,
    's6': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n"
          "    match bucket.remove(&()) { Some((votes, _)) => Some(votes), None => None }",
    's7': BODY_OLD.replace("    Some(votes)", "    let out = Some(votes);\n    out"),
    'u1': "    let row = match t.targets.remove(k) { Some(r) => r, None => return None };\n"
          "    let mut bucket = row.0;" + TAIL,
    'u3': "    let mut bucket = if let Some(row) = t.targets.remove(k) { row.0 } else { return None };" + TAIL,
    'u5': "    let votes = { let row = t.targets.remove(k)?; let mut bucket = row.0; "
          "let (votes, _) = bucket.remove(&())?; votes };\n    Some(votes)",
    'u6': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n"
          "    if let Some((votes, _)) = bucket.remove(&()) { Some(votes) } else { None }",
    'u7': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n    let (votes, set) = bucket.remove(&())?;\n"
          "    drop(set);\n    Some(votes)",
    'u8': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n    let info = bucket.remove(&())?;\n"
          "    let (votes, _) = info;\n    Some(votes)",
    'v1': "    let mut bucket = match t.targets.remove(k)? { (b, _) => b };" + TAIL,
    'v2': "    let mut bucket = { let row = t.targets.remove(k)?; let b = row.0; b };" + TAIL,
    'v3': "    let row = t.targets.remove(k)?;\n    let mut bucket = row.0;\n    let _ = row.1;" + TAIL,
    'v4': "    let row = t.targets.remove(k)?;\n    let rounds = &mut { row }.0;\n"
          "    let (votes, _) = rounds.remove(&())?;\n    Some(votes)",
    'v5': "    let mut row = t.targets.remove(k)?;\n    let bucket = &mut row.0;\n"
          "    let (votes, _) = bucket.remove(&())?;\n    Some(votes)",
}
FUNCTIONS = {
    't1': "fn take_target(t: &mut Tracker, k: &Address) -> Option<L1Map<(), Info>> {\n"
          "    let row = t.targets.remove(k)?;\n    Some(row.0)\n}\n" + HEAD +
          "    let mut bucket = take_target(t, k)?;" + TAIL + "\n}",
    't2': "fn take_target(t: &mut Tracker, k: &Address) -> Option<Bucket> {\n    t.targets.remove(k)\n}\n" + HEAD +
          "    let row = take_target(t, k)?;\n    let mut bucket = row.0;" + TAIL + "\n}",
    't3': "fn take_info(mut bucket: L1Map<(), Info>) -> Option<Votes> {" + TAIL + "\n}\n" + HEAD +
          "    let row = t.targets.remove(k)?;\n    take_info(row.0)\n}",
    't4': HEAD + "    let mut bucket = t.targets.remove(k).map(|row| { let r = row; r.0 })?;" + TAIL + "\n}",
    't5': "fn take_target(t: &mut Tracker, k: &Address) -> Option<L1Map<(), Info>> {\n"
          "    t.targets.remove(k).map(|row| row.0)\n}\n" + HEAD +
          "    let mut bucket = take_target(t, k)?;" + TAIL + "\n}",
}

ROW_OLD = "type Bucket = (L1Map<(), Info>, u64);"
SEQ = "pub struct Seq(u64);\ntype Bucket = (L1Map<(), Info>, Seq);"
SEQ_FIX = [("(L1Map::new(), 5)", "(L1Map::new(), Seq(5))"), ("(rows, 7)", "(rows, Seq(7))")]
# name -> (row type text, further replacements): a second row field that is not Copy, a tuple struct and
# a named struct, each with the p0 body.
ROW_TYPES = {
    'w1': (SEQ, SEQ_FIX),
    'w2': ("pub struct Bucket(L1Map<(), Info>, u64);",
           [("(L1Map::new(), 5)", "Bucket(L1Map::new(), 5)"), ("(rows, 7)", "Bucket(rows, 7)")]),
    'w3': ("pub struct Bucket { rounds: L1Map<(), Info>, n: u64 }",
           [("row.0", "row.rounds"), ("(L1Map::new(), 5)", "Bucket { rounds: L1Map::new(), n: 5 }"),
            ("(rows, 7)", "Bucket { rounds: rows, n: 7 }")]),
    'w4': (SEQ, SEQ_FIX + [("let mut bucket = row.0;", "let (mut bucket, _seq) = row;")]),
}


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def prior():
    spec = importlib.util.spec_from_file_location('prior_check', PRIOR / 'check.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sources():
    probe = (PRIOR / 'probe.rs').read_text()
    check(FN_OLD in probe and BODY_OLD in probe, 'prior probe text')
    out = {n: probe.replace(BODY_OLD, b) for n, b in BODIES.items()}
    out.update({n: probe.replace(FN_OLD, f) for n, f in FUNCTIONS.items()})
    check(ROW_OLD in probe, 'prior row type')
    for name, (row, fixes) in ROW_TYPES.items():
        text = probe.replace(ROW_OLD, row)
        for old, new in fixes:
            check(old in text, f'{name} edit')
            text = text.replace(old, new)
        out[name] = text
    check(out['p0'] == probe, 'p0 is the prior probe')
    return probe, out


def disasm(body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(body, 0)]


def shape(body):
    """Frame size and the rsp slots the row copy, the saved votes and the iterator handle use."""
    ins = disasm(body)
    frame = [int(o.split(', ')[1], 16) for _, m, o in ins if m == 'sub' and o.startswith('rsp, ')]
    stores = [int(x, 16) for _, m, o in ins if m == 'movaps'
              for x in re.findall(r'xmmword ptr \[rsp \+ (0x[0-9a-f]+)\], xmm0', o)]
    handle = [int(x, 16) for _, m, o in ins if m == 'lea' and o.startswith('r14, ')
              for x in re.findall(r'\[rsp \+ (0x[0-9a-f]+)\]', o)]
    return dict(frame=frame[0] if frame else None, xmm0_slots=stores, handle=handle[0] if handle else None)


def target_body(binary):
    text = ELFFile(io.BytesIO(binary)).get_section_by_name('.text')
    start = text['sh_offset'] + DRAIN - text['sh_addr']
    return binary[start:start + SIZE]


def build_one(ck, deps, folder, source, base):
    folder.mkdir()
    (folder / 'base.rs').write_bytes(base)
    (folder / 'probe.rs').write_text(source)
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run(ck.FLAGS + ['-L', 'dependency=' + str(deps), '--extern', 'tikv_jemallocator=' + str(jem),
                   'probe.rs', '-o', 'lib.so'], cwd=folder, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    found = []
    for path in sorted(folder.glob('lib.probe.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym.name != 'take_votes' or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            rel = obj.get_section_by_name('.rela' + sec.name)
            fields = [r['r_offset'] for r in rel.iter_relocations()] if rel else []
            found.append((sec.data()[sym['st_value']:sym['st_value'] + sym['st_size']], fields))
    check(len(found) == 1, 'one take_votes')
    return found[0]


def measure(body, fields, target):
    mask = {i for off in fields for i in range(off, off + 4)}
    n = min(len(body), len(target))
    return dict(size=len(body), body_sha256=sha(body), relocations=len(fields),
                raw_equal=sum(body[i] == target[i] for i in range(n)),
                equal_outside_relocations=sum(body[i] == target[i] or i in mask for i in range(n)),
                **shape(body))


def target_facts(binary):
    check(sha(binary) == NODE, 'node digest')
    target = target_body(binary)
    facts = dict(target_sha256=sha(target), **shape(target))
    # The 40-byte row copy (0x3d/0x4f/0x57) and the 32-byte vote save (0xa5/0xad) share rsp+0x70.
    ins = {a: (m, o) for a, m, o in disasm(target)}
    check(ins[0x3d] == ('mov', 'qword ptr [rsp + 0x90], rax'), 'row tail store')
    check(ins[0x57] == ('movaps', 'xmmword ptr [rsp + 0x70], xmm0'), 'row head store')
    check(ins[0xad] == ('movaps', 'xmmword ptr [rsp + 0x70], xmm0'), 'votes store')
    check(ins[0x156] == ('movaps', 'xmm0, xmmword ptr [rsp + 0x70]'), 'votes reload')
    check(ins[0x1e2] == ('lea', 'rdi, [rsp + 0x70]'), 'unwind drop of the saved votes')
    check(facts['frame'] == 0xb8 and facts['handle'] == 0xa0, 'target frame and handle slot')
    return target, facts


def main():
    mode = sys.argv[1:]
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    target, facts = target_facts(binary)
    probe, srcs = sources()
    record_path = HERE / 'variants.json'
    if mode == ['--static']:
        data = json.loads(record_path.read_text())
        check(data['target'] == facts, 'target facts')
        check(data['prior_probe_sha256'] == sha(probe.encode()), 'prior probe digest')
        check({n: sha(s.encode()) for n, s in srcs.items()} == {n: v['source_sha256'] for n, v in data['variants'].items()},
              'variant sources')
        check(not any(v['size'] == SIZE and v['equal_outside_relocations'] == SIZE for v in data['variants'].values()),
              'no variant recorded as a match')
        print('PASS static', NODE, len(data['variants']), 'variants')
        return
    base = subprocess.check_output(['git', 'show', f'{BASE_REV}:src/node115-base/src/l1_map.rs'])
    check(sha(base) == BASE_SHA, 'base l1_map.rs digest')
    ck = prior()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 '), 'compiler')
    cache = Path('work/jem6').resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--manifest-path', ck.MANIFEST,
                    '--target-dir', cache, '-p', 'tikv-jemallocator', '--release', '-j4'], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deps = cache / 'release/deps'
    rows = {}
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for name, source in sorted(srcs.items()):
            body, fields = build_one(ck, deps, Path(tmp) / name, source, base)
            rows[name] = dict(source_sha256=sha(source.encode()), **measure(body, fields, target))
        again, fields = build_one(ck, deps, Path(tmp) / 'p0-again', srcs['p0'], base)
        check(sha(again) == rows['p0']['body_sha256'], 'two builds of p0')
    for name, row in sorted(rows.items()):
        print(name, row['size'], hex(row['frame']), [hex(x) for x in row['xmm0_slots']],
              hex(row['handle'] or 0), row['raw_equal'], row['equal_outside_relocations'])
    check(not any(r['size'] == SIZE and r['equal_outside_relocations'] == SIZE for r in rows.values()),
          'a variant matched: register it instead of recording a negative result')
    data = json.dumps(dict(node=NODE, rustc=version, flags=ck.FLAGS, base_rev=BASE_REV, base_sha256=BASE_SHA,
                           prior_probe_sha256=sha(probe.encode()), target=facts, variants=rows),
                      indent=1, sort_keys=True) + '\n'
    if mode == ['--write']:
        record_path.write_text(data)
    check(record_path.read_text() == data, 'variants.json changed')
    print('PASS', NODE, len(rows), 'variants rebuilt; none matches 0x3676a30')


if __name__ == '__main__':
    main()
