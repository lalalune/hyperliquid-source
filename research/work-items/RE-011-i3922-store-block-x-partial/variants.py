'''Source-form variants for the partial 0x2a0c920 comparison (issue 3922). MIT.
Each variant replaces only the block_x body in harness/mybin/src/main.rs, rebuilds in a temporary
directory with rustc 1.95.0 (-C save-temps) and reports body length plus normalized objdump diff
lines against the #115 body. Negative results are recorded; none of them beats the committed base.'''
import glob, os, shutil, subprocess, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402
from census import object_functions  # noqa: E402  (path set up by verify)
from elf_index import sections  # noqa: E402

G = 'get_block_at(store, tag, latest, extra).await?'
BASE = '    let Some(Block { header, .. }) = ' + G + ' else { return Ok(None) };\n    conv(header, arg)\n'
VARIANTS = {
    'base_let_else_pattern': BASE,
    'match_pattern_arm': '    match ' + G + ' { Some(Block { header, .. }) => conv(header, arg), None => Ok(None) }\n',
    'match_field_move': '    match ' + G + ' { Some(b) => conv(b.header, arg), None => Ok(None) }\n',
    'if_let_pattern': '    if let Some(Block { header, .. }) = ' + G + ' { conv(header, arg) } else { Ok(None) }\n',
    'let_else_whole_block': '    let Some(b) = ' + G + ' else { return Ok(None) };\n    conv(b.header, arg)\n',
    'map_or_closure': '    ' + G + '.map_or(Ok(None), |b| conv(b.header, arg))\n',
    'match_into_local': '    let header = match ' + G + ' { Some(b) => b.header, None => return Ok(None) };\n    conv(header, arg)\n',
    'match_pattern_into_local': '    let header = match ' + G + ' { Some(Block { header, .. }) => header, None => return Ok(None) };\n    conv(header, arg)\n',
    'map_then_let_else': '    let Some(header) = ' + G + '.map(|b| b.header) else { return Ok(None) };\n    conv(header, arg)\n',
}
EXPECT = {
    'base_let_else_pattern': (1481, 11), 'match_pattern_arm': (1516, 117), 'match_field_move': (1324, 229),
    'if_let_pattern': (1516, 117), 'let_else_whole_block': (1308, 226), 'map_or_closure': (1648, 119),
    'match_into_local': (1244, 196), 'match_pattern_into_local': (1481, 11), 'map_then_let_else': (1516, 186),
}


def build(src, td):
    h = Path(td) / 'harness'
    shutil.copytree(PACKET / 'harness', h)
    (h / 'mybin/src/main.rs').write_text(src)
    env = dict(os.environ, CARGO_TARGET_DIR=str(Path(td) / 'target'))
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-q', '--offline', '--locked', '-p', 'mybin', '--release', '--bin', 'mybin',
                    '--', '-C', 'save-temps'], cwd=h, env=env, check=True)
    hits = [code for o in sorted(glob.glob(str(Path(td) / 'target/release/deps/mybin-*.rcgu.o')))
            for syms, code, rels in object_functions(open(o, 'rb').read()) if syms and syms[0].startswith(verify.SYMBOL_KEY)]
    assert len(hits) == 1, len(hits)
    return hits[0]


def main():
    elf = (verify.ROOT / 'artifacts/node/115/hl-node').read_bytes()
    text = [s for s in sections(elf) if s['name'] == '.text'][0]
    off = text['offset'] + verify.START - text['address']
    t = verify.norm_lines(elf[off:off + verify.END - verify.START])
    main_rs = (PACKET / 'harness/mybin/src/main.rs').read_text()
    assert main_rs.count(BASE) == 1
    bad = 0
    for name, body in VARIANTS.items():
        with tempfile.TemporaryDirectory() as td:
            code = build(main_rs.replace(BASE, body), td)
        n = verify.diff_count(verify.norm_lines(code), t)
        ok = (len(code), n) == EXPECT[name]
        bad += not ok
        print('%-26s len %4d target 1465 diff_lines %3d %s' % (name, len(code), n, 'ok' if ok else 'UNEXPECTED'))
    print('FAIL' if bad else 'PASS: all variant results reproduced; best remains 11 lines (1481 vs 1465 B)')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
