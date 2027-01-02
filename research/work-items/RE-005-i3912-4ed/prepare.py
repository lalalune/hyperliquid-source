"""Select concrete SeqMap roots in a disposable copy of the RE-008 state model."""
from pathlib import Path
import sys

ROOTS = """pub fn exercise_all(b: &[u8]) {
    #[cfg(feature = "second")] second::keep();
    use_it::<exch::SeqMap<Address, extra::NonceSetV>>(b);
    use_it::<exch::SeqMap<User, book::FeeUserState>>(b);
    use_it::<exch::SeqMap<User, book::UserData>>(b);
    use_it::<exch::SeqMap<User, exch::UserCloidTracker>>(b);
    use_it::<exch::FastSeqMap<Oid, book::BookOrderKey>>(b);
    use_it::<exch::FastSeqMap<Oid, exch::Cloid>>(b);
}
mod order_id;
"""


def prepare(h):
    assert h.is_relative_to((Path.cwd() / 'work').resolve())
    for p in (h / 'l/src').glob('*.rs'):
        text = p.read_text(encoding="utf-8").replace('pub fn run(b:', 'pub(crate) fn run(b:')
        if p.name == 'lib.rs':
            text = text[:text.index('pub fn exercise_all(b:')] + ROOTS
        p.write_text(text, encoding="utf-8")


def explicit(path):
    old = "std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>())"
    new = ("let n = hint.unwrap_or(0); let limit = (1024 * 1024) / std::mem::size_of::<T>(); "
           "if n < limit { n } else { limit }")
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1
    path.write_text(text.replace(old, new), encoding="utf-8")


if __name__ == '__main__':
    if sys.argv[1] == '--explicit':
        explicit(Path(sys.argv[2]))
    else:
        prepare(Path(sys.argv[1]).resolve())
