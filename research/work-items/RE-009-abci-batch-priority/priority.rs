fn by_priority(rows: Vec<Checked>) -> Vec<Checked> {
    let (mut first, mut alo, mut cancel, mut rest) = (vec![], vec![], vec![], vec![]);
    for row in rows {
        let kind = &row.action.kind;
        if kind.tag == 0x86 {
            first.push(row)
        } else if unsafe { ext_bool(kind) } {
            cancel.push(row)
        } else if unsafe { ext_alo(kind) } {
            alo.push(row)
        } else {
            rest.push(row)
        }
    }
    first
        .into_iter()
        .chain(alo)
        .chain(cancel)
        .chain(rest)
        .collect()
}
