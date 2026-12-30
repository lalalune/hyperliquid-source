"""Build the outcome line writer for x86-64 Linux and return its ThinLTO objects. Nothing that is built is run. MIT.

The sources come from RE-008-i3926-borrowed-rpc-reports and the packets it uses; every edit applies to a copy under work/.
quad.rs and label.rs serialize a four-element tuple whose label part is one helper; row.rs is the record; writer.rs is the function under
comparison. The first link uses inline thresholds 410 (normal) and 115 (cold) and prints its decisions. The second link uses the default
thresholds and replays only the decisions in DECISIONS for that function. Which kinds of decision to replay was chosen from the call
structure of the node: the two closing brackets are calls there, so the inlinings below `end_array` are left out.
"""
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-008-i3926-borrowed-rpc-reports'
TARGET = 'x86_64-unknown-linux-gnu'
DECISIONS = re.compile(r"'[^']*(6begin4|17extend_from_slice)17h[^']*' inlined into '[^']+9put_owned17h")

sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE))
spec = importlib.util.spec_from_file_location('borrowed_build', BASE / 'build.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
tools = B.q.tools
real_run, real_model = subprocess.run, B.model


def run(command, **options):
    """Compile for Linux on any host and never link."""
    command = [c for c in command if str(c) not in ('-Cllvm-args=-threads=1', '-Cllvm-args=-threads=2')]
    if command[0] == 'rustc' and '--target' not in command and '-Vv' not in command:
        command += ['--target', TARGET, '-Clinker=true']
    return real_run(command, **options)


def dependencies(out, project):
    target = out / 'deps'
    empty = out / 'libjemalloc.a'  # an archive without members: nothing is linked
    empty.write_bytes(b'!<arch>\n')
    env = dict(os.environ, CARGO_NET_OFFLINE='true', RUSTFLAGS='-Clinker=true', JEMALLOC_OVERRIDE=str(empty))
    real_run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '--workspace', '--target-dir', target, '--target', TARGET],
             cwd=project, env=env, check=True)
    deps = target / TARGET / 'release/deps'
    for pattern in ('*.dylib', '*.so'):
        for macro in (target / 'release/deps').glob(pattern):
            shutil.copy(macro, deps)
    return deps


def edit(project):
    B.specialize(project)
    text = lambda name: (HERE / name).read_text(encoding="utf-8")
    js = project / 'vendor/serde_json-1.0.154/src/tagged.rs'
    s = tools.replace_once(js.read_text(encoding="utf-8"), 'macro_rules! tagged_method {\n    () => {\n', 'macro_rules! tagged_method {\n    () => {\n' + text('quad.rs'))
    s = tools.replace_once(s, 'impl<W: io::Write, F: Formatter> Serializer<W, F> {\n', 'impl<W: io::Write, F: Formatter> Serializer<W, F> {\n' + text('label.rs'))
    js.write_text(s, encoding="utf-8")
    core = project / 'vendor/serde_core-1.0.229/src/ser/mod.rs'
    trait = (BASE / 'trait.rs').read_text(encoding="utf-8")
    core.write_text(tools.replace_once(core.read_text(encoding="utf-8"), trait, trait + """
/// Four fields.
#[inline]
fn quad<K: Serialize, A: Serialize, B: Serialize>(self, fields: &(&str, K, A, B)) -> Result<Self::Ok, Self::Error> { fields.serialize(self) }
"""), encoding="utf-8")
    records = project / 'base/src/records.rs'
    s = tools.replace_once(records.read_text(encoding="utf-8"), '    pub fn text(&mut self', """    /// 0x14c38a0. Appends LF to an owned line.
    #[inline(never)]
    pub fn owned(&mut self, now: NaiveDateTime, mut text: String) { text.push('\\n'); self.line(now, text.as_bytes()); }

    pub fn text(&mut self""")
    records.write_text(s + text('writer.rs'), encoding="utf-8")


def link(source, args, dest, flags, capture=False):
    dest.mkdir()
    r = subprocess.run([*args, *flags, '--out-dir', dest, 'main.rs'], cwd=source, text=True, stderr=subprocess.PIPE,
                       env=dict(os.environ, CARGO_MAKEFLAGS=''))
    if r.returncode:
        raise SystemExit('FAILED: link\n' + r.stderr[-3000:])
    return r.stderr if capture else {re.sub(r'[0-9a-f]{16}', '', f.name): f.read_bytes() for f in sorted(dest.glob('hl.node.*.rcgu.o')) if 'no-opt' not in f.name}


def build(out):
    subprocess.run, tools.deps = run, dependencies
    row = (HERE / 'row.rs').read_text(encoding="utf-8")
    B.model = lambda: real_model().replace('pub fn retain() {', row + '\npub fn retain() {\n    black_box(outcome_at as *const ());')
    try:
        project = B.q.stream.prepare(out)
        edit(project)
        source = out / 'node'
        args = B.compile_node(project, B.libs(out, project, ''), source, tests=False)
        trace = link(source, args, source / 'pilot', [
            '-Cllvm-args=-pass-remarks=inline -inline-threshold=410 -inline-cold-callsite-threshold=115'], capture=True)
        chosen = ['remark: x: ' + line[line.index("'_ZN"):] for line in trace.splitlines() if DECISIONS.search(line) and '9end_array17h' not in line]
        if len(chosen) != 5:
            raise SystemExit(f'FAILED: expected 5 decisions, got {len(chosen)}')
        log = source / 'decisions.log'
        log.write_text('\n'.join(chosen) + '\n', encoding="utf-8")
        plain = link(source, args, source / 'default', [])
        return link(source, args, source / 'live', [f'-Cllvm-args=-cgscc-inline-replay={log}']), plain
    finally:
        subprocess.run, B.model = real_run, real_model
