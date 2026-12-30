"""Build three node #115 report framers from the production sources and locked artifacts."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-012-node115-report-lines'))
from build import bodies


def sources(out, control):
    source = (ROOT/'src/node115-base/src/daily_liner.rs').read_text(encoding="utf-8")
    start = source.index('        #[inline(never)]', source.index('    pub fn write_text_line'))
    end = source.index('        self.write_with(', start)
    frame = textwrap.dedent(source[start:end]).replace('fn write_frame', 'pub fn write_frame')
    logs = bodies()
    key = logs[:logs.index('// At 0x476f4a0')]
    marker = '    writer.write_text_line(&now, '
    if logs.count(marker) != 1 or frame.count("text.push('\\n');") != 1:
        raise ValueError('production frame changed')
    expr = logs.split(marker)[1].split(');\n')[0]
    if expr != '|| serde_json::to_string(&line)':
        raise ValueError('expected a borrowed JSON tuple')
    # This specialization borrows the tuple directly. Its owning caller
    # in the linked build retains the value through publication.
    expr = expr.replace('(&line)', '(line)')
    if control == 'str':
        frame = frame.replace("text.push('\\n');", 'text.push_str("\\n");')
    if control == 'cr':
        frame = frame.replace("text.push('\\n');", "text.push('\\r');")
    (out/'frame.rs').write_text(frame, encoding="utf-8")
    (out/'logs.rs').write_text(key+'''
#[inline(always)]
fn write<T: Serialize>(writer: &mut RecordWriter, time: &NaiveDateTime, line: &(NaiveDateTime,T)) {
    crate::daily_liner::write_frame(writer, time, '''+expr+''')
}
''', encoding="utf-8")


def build(messages, out, control):
    artifacts = [r for r in map(json.loads, messages.read_text(encoding="utf-8").splitlines())
                 if r['reason'] == 'compiler-artifact']
    out.mkdir()
    out = out.resolve()
    sources(out, control)
    deps = set()
    args = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
            '--crate-name=line', '--crate-type=bin', '--emit=obj', '-Crelocation-model=pie',
            '-Ccodegen-units=3', '-Clto=thin', '--out-dir', str(out)]
    for name in ('node115_base', 'anyhow', 'chrono', 'serde', 'serde_json', 'tikv_jemallocator', 'net_utils'):
        path, = [Path(f).resolve(strict=True) for r in artifacts if r['target']['name'] == name
                 and (name != 'anyhow' or '/vendor/anyhow-' not in r['manifest_path'])
                 for f in r['filenames'] if f.endswith('.rlib')]
        deps.add(path.parent)
        label = 'source_base' if name == 'node115_base' else name
        args.extend(['--extern', label+'='+str(path)])
    root, = deps
    subprocess.run(args+['-L', 'dependency='+str(root), str(HERE/'frame.rs')], check=True,
                   env=dict(os.environ, PRODUCTION_LOGS=str(out/'logs.rs'),
                            PRODUCTION_FRAME=str(out/'frame.rs')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('messages', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--control', choices=('cr', 'str'))
    opts = parser.parse_args()
    build(opts.messages, opts.out, opts.control)
