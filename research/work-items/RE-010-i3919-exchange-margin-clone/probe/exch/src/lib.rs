use base::{Tier, copy_tiers};
use std::mem::MaybeUninit;
#[repr(C)]
pub struct Table {
    description: String,
    tiers: Vec<Tier>,
}
#[repr(C)]
pub struct Destination {
    description: MaybeUninit<String>,
    tiers: MaybeUninit<Vec<Tier>>,
}
#[inline(never)]
fn duplicate(out: &mut Destination, table: &Table) {
    let description = table.description.clone();
    out.tiers.write(copy_tiers(&table.tiers));
    out.description.write(description);
}
#[repr(C)]
pub struct Vote {
    tag: u64,
    table: Table,
}
#[unsafe(no_mangle)]
pub fn copy_vote(table: &Table) -> Vote {
    let mut out = Destination {
        description: MaybeUninit::uninit(),
        tiers: MaybeUninit::uninit(),
    };
    duplicate(&mut out, table);
    // SAFETY: both writes are complete when duplicate returns normally.
    let table = unsafe {
        Table {
            description: out.description.assume_init(),
            tiers: out.tiers.assume_init(),
        }
    };
    Vote { tag: 26, table }
}
use base::{Word, copy_words};
#[unsafe(no_mangle)]
#[inline(never)]
pub fn clone_words(v: &Vec<Word>) -> Vec<Word> {
    copy_words(v)
}
#[repr(C)]
pub struct WordVote {
    tag: u64,
    words: Vec<Word>,
}
#[unsafe(no_mangle)]
pub fn copy_word_vote(v: &Vec<Word>) -> WordVote {
    WordVote {
        tag: 42,
        words: clone_words(v),
    }
}
