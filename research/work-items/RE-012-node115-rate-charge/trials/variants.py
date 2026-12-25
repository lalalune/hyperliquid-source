"""Rebuild the packet probe with one source change at a time and run compare.py on each.
Compiles only; nothing is executed. Usage, from the repository root: python3 variants.py OUTPUT_DIRECTORY"""
import os, shutil, subprocess, sys

PACKET = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(PACKET)))
ADD = '        row.amount = row.amount.saturating_add(amount);\n'
NEVER = chr(35) + '[inline(never)]'
MAIN = '''fn main() {
    black_box(RateBuckets::charge as *const ());'''
CALLERS = (NEVER + '''
fn call_a(b: &mut RateBuckets, key: IpAddr, start: u64, end: u64) -> bool {
    b.charge(key, end - start + 1, 10_000)
}
''' + NEVER + '''
fn call_b(b: &mut RateBuckets, key: IpAddr) -> bool {
    b.charge(key, 1, 1_000)
}
''' + NEVER + '''
fn call_c(b: &mut RateBuckets, key: IpAddr) -> bool {
    b.charge(key, 1, 1)
}
fn main() {
    black_box(call_a as *const ());
    black_box(call_b as *const ());
    black_box(call_c as *const ());''')
GENERIC = [
    ('struct Output {', 'struct Output<K> {'),
    ('    unresolved: [u8; 152],\n}', '    unresolved: [u8; 152],\n    _k: std::marker::PhantomData<K>,\n}'),
    ('impl Output {', 'impl<K> Output<K> {'),
    ('fn write(&mut self, record: (NaiveDateTime, IpAddr))', 'fn write(&mut self, record: (NaiveDateTime, K))'),
    ('pub struct RateBuckets {', 'pub struct RateBuckets<K> {'),
    ('    observer: Option<Output>,', '    observer: Option<Output<K>>,'),
    ('    usage: HashMap<IpAddr, Usage>,', '    usage: HashMap<K, Usage>,'),
    ('    exempt: fn(IpAddr) -> bool,', '    exempt: fn(K) -> bool,'),
    ('    over_multiplier: HashMap<IpAddr, u64>,', '    over_multiplier: HashMap<K, u64>,'),
    ('    rejected: HashSet<IpAddr>,', '    rejected: HashSet<K>,'),
    ('    alerts: HashMap<IpAddr, u64>,', '    alerts: HashMap<K, u64>,'),
    ('impl RateBuckets {', 'impl<K: std::hash::Hash + Eq + Copy> RateBuckets<K> {'),
    ('pub fn charge(&mut self, key: IpAddr,', 'pub fn charge(&mut self, key: K,'),
    ('fn company(b: &mut RateBuckets,', 'fn company(b: &mut RateBuckets<IpAddr>,'),
    ('RateBuckets::charge as', 'RateBuckets::<IpAddr>::charge as'),
    ('size_of::<Option<Output>>', 'size_of::<Option<Output<IpAddr>>>'),
    ('size_of::<RateBuckets>()', 'size_of::<RateBuckets<IpAddr>>()'),
]
VARIANTS = [
    ('committed source', []),
    ('amount: let old = row.amount; row.amount = old.saturating_add(amount)',
     [(ADD, '        let old = row.amount;\n        row.amount = old.saturating_add(amount);\n')]),
    ('amount: overflowing_add, if o { MAX } else { s }',
     [(ADD, '        let (s, o) = row.amount.overflowing_add(amount);\n        row.amount = if o { u64::MAX } else { s };\n')]),
    ('amount: wrapping_add(..).max(row.amount).max(amount)',
     [(ADD, '        row.amount = row.amount.wrapping_add(amount).max(row.amount).max(amount);\n')]),
    ('amount: if amount > MAX - row.amount { MAX } else { sum }',
     [(ADD, '        row.amount = if amount > u64::MAX - row.amount { u64::MAX } else { row.amount + amount };\n')]),
    ('amount: match MAX.checked_sub(amount) guard',
     [(ADD, '        row.amount = match u64::MAX.checked_sub(amount) { Some(room) if row.amount <= room => row.amount + amount, _ => u64::MAX };\n')]),
    ('RateBuckets generic over the key K, instantiated for IpAddr', GENERIC),
    ('charge internal: three direct callers passing (end - start + 1, 10000), (1, 1000), (1, 1)', [(MAIN, CALLERS)]),
]

NODE_FORM = '        // The node keeps both the plain sum and the saturated value and selects on the\n        // overflow flag (cmovb then cmovae at 0x59db4d1). A bare saturating_add folds to\n        // one cmovb. `if sum < row.amount` in place of the flag gives the same instructions.\n        let (sum, overflow) = row.amount.overflowing_add(amount);\n        let saturated = row.amount.saturating_add(amount);\n        row.amount = if overflow { saturated } else { sum };\n'
PLAIN = "        row.amount = row.amount.saturating_add(amount);\n"


def plain(text):
    """The probe with the earlier one-line saturating_add, as these trials used."""
    assert text.count(NODE_FORM) == 1
    return text.replace(NODE_FORM, PLAIN)


def main():
    out = os.path.realpath(sys.argv[1])
    work = os.path.join(out, 'x', 'y', 'rc')
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(PACKET, work, ignore=shutil.ignore_patterns('trials'))
    link = os.path.join(out, 'src')
    if not os.path.lexists(link):
        os.symlink(os.path.join(REPO, 'src'), link)
    src = os.path.join(work, 'src', 'main.rs')
    orig = plain(open(src).read())
    cmp = open(os.path.join(work, 'compare.py')).read().replace("'RateBuckets6charge' in n", "'6charge17h' in n")
    open(os.path.join(work, 'compare.py'), 'w').write(cmp)
    for name, edits in VARIANTS:
        text = orig
        for old, new in edits:
            assert text.count(old) == 1, old
            text = text.replace(old, new)
        open(src, 'w').write(text)
        env = dict(os.environ, CARGO_INCREMENTAL='0', CARGO_TARGET_DIR=os.path.join(out, 'target'))
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q'],
                       cwd=work, env=env, check=True, stderr=subprocess.DEVNULL)
        res = subprocess.run(['python3', '-B', os.path.join(work, 'compare.py'),
                              os.path.join(out, 'target', 'release', 'rate-charge')],
                             cwd=REPO, capture_output=True, text=True, check=True).stdout.splitlines()
        print('== ' + name)
        print('\n'.join(res[:10]))
    open(src, 'w').write(orig)

main()
