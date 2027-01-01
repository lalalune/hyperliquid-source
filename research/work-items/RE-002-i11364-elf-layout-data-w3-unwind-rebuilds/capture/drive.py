"""MIT. RE-002 #11364 elf-layout-data w3 wave 6: compile scripts of packets without crates, under a rustc shim.

drive.py [N] takes the N packets that the most open functions reach at the end of their .text
window's prior_candidate chain (work/w13/chains.json, written by plan.py with
chains.py's chain()), and runs each packet's own compile commands: the `$ python3 <packet script>` lines of its
offline.log, or else every packet script that calls rustc or cargo, without arguments. PATH and
RUSTC_WRAPPER point at ./rustc, which runs the real rustc 1.95.0 with the same arguments plus
-C save-temps (no codegen change) and copies the relocatable objects it leaves to work/w13/cap.
match.py then binds them. After each packet the checkout is restored (git checkout, git clean, new
work/ folders removed). Output: work/w13/extract/ (W3_EXTRACT for register.py), log work/w13/drive.jsonl.
Packet scripts compile harness sources only; the node is read as data, never run.
"""
import json, os, re, shlex, shutil, subprocess, sys, time
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import match as M
ROOT = M.ROOT; HERE = Path(__file__).resolve().parent; W = ROOT / 'work/w13'; OUT = W / 'extract'; CAP = W / 'cap'
SKIP = {'RE-001-node115-exact-copy-registration'}
BAD = re.compile(r'--(write|update|register|apply|fix|regen|import)\b')
def commands(packet):
    d = ROOT / 'research/work-items' / packet
    cmds = []
    log = d / 'offline.log'
    if log.exists():
        for l in log.read_text(errors='replace').splitlines():
            if not l.startswith('$ '): continue
            l = re.sub(r'\s+\(.*$|\s+#.*$', '', l[2:].strip())
            try: w = shlex.split(l)
            except ValueError: continue
            while w and '=' in w[0] and not w[0].startswith('-'): w = w[1:]
            if not w: continue
            if w[0].startswith('python'): w = w[1:]
            while w and w[0].startswith('-') : w = w[1:]
            if not w or not w[0].endswith('.py') or BAD.search(l) or '-m' in w[:1]: continue
            s = w[0] if '/' in w[0] else f'research/work-items/{packet}/{w[0]}'
            if not s.startswith(f'research/work-items/{packet}/') or not (ROOT / s).exists(): continue
            if any(a.startswith('/tmp') or a.startswith('work/') for a in w[1:]): continue
            cmds.append(['python3', '-B', s] + w[1:])
    if not cmds:
        for p in sorted(d.glob('*.py')):
            t = p.read_text(errors='replace')
            if 'rustc' in t or 'cargo' in t:
                cmds.append(['python3', '-B', str(p.relative_to(ROOT))])
    seen, out = set(), []
    for c in cmds:
        if tuple(c) not in seen: seen.add(tuple(c)); out.append(c)
    return out[:4]
def restore():
    subprocess.run(['git', 'checkout', '-q', '--', '.'], cwd=ROOT)
    subprocess.run(['git', 'clean', '-fdq'], cwd=ROOT)
    for p in (ROOT / 'work').iterdir():
        if p.name not in WORK0:
            shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()
WORK0 = {p.name for p in (ROOT / 'work').iterdir()} | {'w13'}
def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    ch = json.load(open(W / 'chains.json'))
    order = Counter(l[-1] for l in ch.values() if l)
    done = set()
    logp = W / 'drive.jsonl'
    if logp.exists():
        done = {json.loads(l)['packet'] for l in logp.read_text().splitlines()}
    env = dict(os.environ, PATH=f'{HERE}:' + os.environ['PATH'], W13_CAPTURE=str(CAP),
               RUSTC_WRAPPER=str(HERE / 'rustc'), CARGO_BUILD_JOBS='8', PYTHONDONTWRITEBYTECODE='1')
    for packet, k in sorted(order.items(), key=lambda kv: (-kv[1], kv[0]))[:n]:
        if packet in done or packet in SKIP or (W / 'STOP').exists(): continue
        if shutil.disk_usage('/').free < 6e9:
            print('low disk, stop'); return
        cmds = commands(packet)
        shutil.rmtree(CAP, ignore_errors=True)
        rec = dict(packet=packet, open=k, cmds=[' '.join(c) for c in cmds], rc=[])
        t0 = time.time()
        for c in cmds:
            try:
                r = subprocess.run(['nice'] + c, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=900)
                rec['rc'].append(r.returncode)
            except subprocess.TimeoutExpired:
                rec['rc'].append('timeout')
            subprocess.run(['pkill', '-f', f'{HERE}/rustc'], stderr=subprocess.DEVNULL)  # only our shim children
        restore()
        rec['objects'] = len(list(CAP.glob('*.o'))) if CAP.exists() else 0
        if rec['objects']:
            d = M.match(CAP, packet, packet, OUT)
            rec['found'] = d['found']
        rec['seconds'] = round(time.time() - t0)
        with open(logp, 'a') as f: f.write(json.dumps(rec) + '\n')
        print(json.dumps(rec), flush=True)
        shutil.rmtree(CAP, ignore_errors=True)
if __name__ == '__main__':
    main()
