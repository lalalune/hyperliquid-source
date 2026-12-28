from pathlib import Path
import sys, subprocess

p = Path(__file__).parent
w = Path(sys.argv[1])
variant = sys.argv[2]
subprocess.run([sys.executable, p.parent/f'start-{variant}-joined/join.py', w], check=True)
src = w/'joined.rs'
s = src.read_text(encoding="utf-8")
def cut(s, a, b):
    i = s.index(a)
    return s[:i] + s[s.index(b, i):]

s = cut(s, '            #[link_name = "boundary_enqueue"]', '            #[link_name = "boundary_lookup"]')
s = cut(s, '    pub(super) unsafe fn enqueue', '    pub(super) unsafe fn lookup')
s = s.replace('pub struct Key(pub Time, pub User, pub u64);', (p/'queue.rs').read_text(encoding="utf-8"))
s = s.replace('pub due: Time','pub due: Due').replace('Tracker(pub [usize; 3]', 'Tracker(pub Queue')
s = s.replace('enqueue(&mut tracker.0, Key(due, user, id));','tracker.0.push(Reverse(Key(due, user, id)));')
src.write_text(s, encoding="utf-8")
cases = w/'cases.rs'
t = cut(cases.read_text(encoding="utf-8"), 'unsafe fn enqueue', 'unsafe fn lookup')
t = t.replace('Tracker([0; 3]', 'Tracker(Queue::new()').replace('tracker.0[0]', 'tracker.0.len()')
t = t.replace('tracker.0,','tracker.0.as_slice().to_vec(),').replace('before.0[0]', 'before.0.len()')
t = t.replace('due: Time((1970 << 13) | 96, 3, 2)', 'due: fixed_due()')
t = t.replace('order.due.0,','order.due.0.get(),')
t = t.replace('    drop(events);','    assert!(tracker.0.iter().all(|k| *k == Reverse(Key(fixed_due(), [8; 20], 10))));\n    drop(events);')
cases.write_text(t + (p/'ordering.rs').read_text(encoding="utf-8"), encoding="utf-8")
