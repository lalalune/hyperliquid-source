#!/usr/bin/env python3
"""Combine the existing MIT row, paired key and table models in scratch."""
from pathlib import Path
import shutil
import sys

WORK = Path('research/work-items')


def replace(s, a, b):
    if s.count(a)!=1:
        raise ValueError('unexpected source '+a)
    return s.replace(a,b)


def build(shared,out):
    acct = WORK/'RE-009-i3910-account-batch'
    slot = WORK/'RE-009-i3923-abci-slot-batch'
    error = WORK/'RE-009-i3910-slot-release'
    dst = out/'account'
    dst.mkdir(parents=True,exist_ok=True)
    source = (acct/'main.rs').read_text()
    source = replace(source,'    pub path: String,\n    pub name: String,\n    pub rocks: Box<rocksdb::DB>,',
                     '    pub rocks: rocksdb::DB,')
    source = replace(source,'fn main() {','''fn main() {
    black_box(write as fn(&rocksdb::DB, rocksdb::WriteBatch) -> bool);''')
    source += '''
fn write(db: &rocksdb::DB, batch: rocksdb::WriteBatch) -> bool {
    db.write(batch).is_ok()
}
'''
    (dst/'account.rs').write_text(source)

    dst = out/'batch'
    dst.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(error/'rowerror.rs',dst/'rowerror.rs')
    model = (shared/'delete/combined.rs').read_text()
    model = replace(model,'k.map(|b| b)','std::array::from_fn(|i| k[i])')
    row = (error/'probe.rs').read_text()
    row = row[row.index('mod rowerror;'):row.index('// Retain the compiler')]
    row = replace(row,'struct Row([u64; 7], Result<[u64; 4], OwnedError>);',
                  'struct Row(Key, Result<Slot, OwnedError>);')
    row += '''#[inline(never)]
unsafe fn remove_rows(t: &mut Table, rows: Vec<Row>) {
    batch(t, rows.into_iter().map(|r| r.0))
}
'''
    model = model[:model.index('// Model the observed')] + row + model[model.index('type Read<T>'):]
    model = model[:model.index('mod builders')] + (slot/'parts.rs').read_text() + model[model.index('    pub(super) fn get('):]
    model = model[:model.index('fn main() {')] + '''fn main() {
    std::hint::black_box([
        slot_key as *const (), acct_key as *const (), code_key as *const (),
        erase_account as *const (), erase_slot as *const (),
        remove_rows as *const (), write as *const (), many as *const (),
        copy_prefix as *const (), reserve_slots as *const (),
    ]);
}
'''
    (dst/'batch.rs').write_text(model)


if __name__=='__main__':
    build(Path(sys.argv[1]), Path(sys.argv[2]))
