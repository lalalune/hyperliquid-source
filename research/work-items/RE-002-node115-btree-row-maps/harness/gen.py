"""gen.py SEED SRC : company of the row-map crate, chosen by a seed"""
import random, sys, json, re
KEEP = 'pub fn keep() {\n'
def config(seed, template):
    r = random.Random(seed)
    body = template[template.index(KEEP)+len(KEEP):]
    calls = [l.strip() for l in body[:body.index('\n}\n')].split('\n')]
    trees = [c for c in calls if c.startswith('tree::')]; nested = [c for c in calls if c.startswith('nested::')]
    k = r.choice([len(trees), len(trees), 16, 8, 4, 2])
    if k < len(trees): trees = r.sample(trees, k)
    p = r.choice([1, 1, .8, .5])
    nested = [c for c in nested if r.random() < p]
    return dict(seed=seed, calls=nested+trees, cgu=r.choice([1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 16, 16, 24, 32, 48, 64, 128, 256]),
                ballast=[int(10**r.uniform(2, 4.3)) for _ in range(r.choice([0, 0, 0, 1, 2, 4, 8]))])
def write(c, template, src):
    a = template.index(KEEP)+len(KEEP); b = template.index('\n}\n', a)
    n = len(c['ballast'])
    s = template[:a]+''.join('    '+x+'\n' for x in c['calls'])
    s += ''.join(f'    black_box(ballast{i}::run as *const ());\n' for i in range(n))+template[b+1:]
    for i, size in enumerate(c['ballast']):
        s += f'pub mod ballast{i} {{\n    #[inline(never)]\n    pub fn run(mut a: u64) -> u64 {{\n'
        s += ''.join(f'        a = a.rotate_left({k%63+1}) ^ {k+7*i};\n' for k in range(max(1, size//8)))+'        a\n    }\n}\n'
    open(src+'/lib.rs', 'w').write(s)
if __name__ == '__main__':
    t = open(sys.argv[2]+'/rows.rs').read()
    c = config(int(sys.argv[1]), t); write(c, t, sys.argv[2]); print(json.dumps(c))
