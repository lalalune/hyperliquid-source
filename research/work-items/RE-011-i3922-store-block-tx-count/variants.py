#!/usr/bin/env python3
'''Rebuild source variants of the 0x2a0c2d0 harness and compare each with the #115 body (Refs 3922). MIT.
Each variant copies harness/ to a temporary directory and applies one text edit.'''
import shutil, subprocess, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify as v  # noqa: E402
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
FINAL = '    let Some(Block { header, .. }) = get_block_at(store, tag, latest, extra).await? else { return Ok(None) };\n    Ok(Some(U256::from(header.body.transactions.len())))'
G = 'get_block_at(store, tag, latest, extra).await'
OLD_TAIL = [
    ('pub struct T38 { pub head: [u64; 3], pub node: Node }', 'pub struct T38 { pub key: String, pub val: Val }\npub enum Val { Map(std::collections::BTreeMap<u64, String>), List(Vec<String>) }'),
    ('pub enum Tail { Map(std::collections::BTreeMap<u64, Node>), Deque', 'pub enum Tail { Map(std::collections::BTreeMap<String, Vec<u8>>), Deque'),
    ('sink_iter_a(m: std::collections::BTreeMap<u64, Node>)', 'sink_iter_a(m: std::collections::BTreeMap<String, Vec<u8>>)'),
    ('IntoIter<u64, Node>', 'IntoIter<String, Vec<u8>>'),
    ('== 0x38 && std::mem::size_of::<Node>() == 0x20', '== 0x38 && std::mem::size_of::<Node>() >= 0x20'),
]
VARIANTS = [
    ('final', [], None),
    ('let_else_into_header', [(FINAL, '    let Some(b) = ' + G + '? else { return Ok(None) };\n    Ok(Some(U256::from(b.into_header().body.transactions.len())))')], None),
    ('question_map_into_header', [(FINAL, '    Ok(' + G + '?.map(|b| U256::from(b.into_header().body.transactions.len())))')], None),
    ('match_some_pattern', [(FINAL, '    let header = match ' + G + '? { Some(Block { header, .. }) => header, None => return Ok(None) };\n    Ok(Some(U256::from(header.body.transactions.len())))')], None),
    ('map_pattern_closure', [(FINAL, '    Ok(' + G + '?.map(|Block { header, .. }| U256::from(header.body.transactions.len())))')], None),
    ('flat_tail_types', OLD_TAIL, None),
    ('bytes_1_12_2', [], '1.12.2'),
]


def main():
    data = v.BINARY.read_bytes()
    tgt = v.va_bytes(data, sections(data), v.START, v.END - v.START)
    for name, edits, bytes_ver in VARIANTS:
        with tempfile.TemporaryDirectory() as td:
            h = Path(td) / 'harness'
            shutil.copytree(PACKET / 'harness', h)
            m = h / 'mybin' / 'src' / 'main.rs'
            s = m.read_text(encoding='utf-8')
            for a, b in edits:
                assert a in s, (name, a)
                s = s.replace(a, b)
            m.write_text(s, encoding='utf-8')
            if bytes_ver:
                (h / 'mybin' / 'Cargo.toml').write_text((h / 'mybin' / 'Cargo.toml').read_text().replace('bytes = "=1.11.1"', 'bytes = "=' + bytes_ver + '"'))
                subprocess.run(['cargo', '+1.95.0', 'update', '-q', '--offline', '-p', 'bytes', '--precise', bytes_ver], cwd=h, check=True)
            try:
                code, rels, _ = v.build(h, Path(td) / 'target')
            except SystemExit:
                print('variant %-26s build/extract failed' % name)
                continue
        R = [{'offset': o, 'type': t, 'addend': a, 'width': 4} for o, t, a in rels]
        if len(code) != len(tgt):
            print('variant %-26s %d B != %d B' % (name, len(code), len(tgt)))
            continue
        c = compare(code, tgt, R)
        print('variant %-26s %d B raw_equal %d non_relocation_diffs %d qualified %s' % (name, len(code), c['raw_equal_bytes'], len(c['non_relocation_difference_offsets']), c['relocation_qualified']))


if __name__ == '__main__':
    main()
