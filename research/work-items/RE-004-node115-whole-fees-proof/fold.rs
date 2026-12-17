type Key = [u8; 20];
#[repr(C)]
pub struct Row {
    prefix: [u64; 3],
    key: Key,
    tail: [u8; 20],
}
type Rows<'a> = Option<&'a Vec<Row>>;
type Range<'a> = Option<std::slice::Iter<'a, Row>>;
pub struct Seg<'a> {
    lead: (u8, Key),
    body: Option<(Option<Rows<'a>>, Range<'a>, Range<'a>)>,
}
// Opaque map handle. Only the external helpers interpret the storage.
pub struct Maps {
    _opaque: u64,
}
unsafe extern "Rust" {
    #[cfg_attr(extended, link_name = "accumulate_extended")]
    #[cfg_attr(not(extended), link_name = "accumulate_compact")]
    fn single(m: &mut &&Maps, seed: u64, key: &Key) -> u64;
    #[cfg_attr(extended, link_name = "users_extended")]
    #[cfg_attr(not(extended), link_name = "users_compact")]
    fn batch(rows: Rows, seed: u64, m: &&Maps) -> u64;
}
pub fn sum(it: Seg, seed: u64, m: &Maps) -> u64 {
    let mut s = seed;
    if it.lead.0 != 2 {
        let mut view = &m;
        if it.lead.0 == 1 {
            let k = it.lead.1;
            let arg = (s, k);
            s = unsafe { single(&mut view, arg.0, &arg.1) };
        }
    }
    if let Some((middle, first, last)) = it.body {
        let maps = m;
        let run = |s, rows: std::slice::Iter<Row>| {
            let mut view = &maps;
            rows.fold(s, |t, row| {
                let arg = (t, row.key);
                unsafe { single(&mut view, arg.0, &arg.1) }
            })
        };
        if let Some(rows) = first {
            s = run(s, rows);
        }
        if let Some(rows) = middle {
            s = unsafe { batch(rows, s, &maps) };
        }
        if let Some(rows) = last {
            s = run(s, rows);
        }
    }
    s
}
