// Separate comparison build. The sorter and market conversion preserve
// their observed call boundaries. These functions are never executed.
extern "Rust" {
    fn asset_projection(asset: u64, market: Market, row: &Row) -> Item;
    fn collect_margins(iter: &mut Pairs) -> Vec<Entry>;

    fn large(v: &mut [Entry], token: &&());
    fn classify(classes: &u64, token: u64) -> u8;
}
#[inline(never)]
unsafe fn universe(iter: impl Iterator<Item = Item>) -> Universe {
    iter.collect()
}
#[inline(never)]
unsafe fn item(asset: u64, m: Market, r: &Row) -> Item {
    asset_projection(asset, m, r)
}
#[inline(never)]
#[no_mangle]
unsafe fn margins(iter: Pairs) -> Margins {
    let mut v = {
        let mut it = iter;
        collect(&mut it)
    };
    let token = ();
    sort(&mut v, &token);
    dedup(&mut v);
    build(v)
}
type Entry = (u32, Value);
#[inline(never)]
unsafe fn collect(iter: &mut Pairs) -> Vec<Entry> {
    collect_margins(iter)
}
#[no_mangle]
pub fn shrink(v: &mut VecDeque<Entry>, n: usize) {
    v.shrink_to(n)
}
#[inline(never)]
fn dedup(v: &mut Vec<Entry>) {
    v.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    })
}
#[inline(never)]
fn tree(it: std::vec::IntoIter<Entry>) -> BTreeMap<u32, Value> {
    it.collect()
}
#[inline(never)]
fn small(v: &mut [Entry], start: usize, token: &&()) {
    std::hint::black_box(token);
    for i in start..v.len() {
        let mut j = i;
        while j > 0 && v[j].0 < v[j - 1].0 {
            v.swap(j, j - 1);
            j -= 1;
        }
    }
}
#[inline]
unsafe fn sort(v: &mut [Entry], token: &()) {
    let cmp = token;
    if v.len() < 2 {
        return;
    }
    std::hint::cold_path();
    if v.len() <= 20 {
        small(v, 1, &cmp)
    } else {
        unsafe { large(v, &cmp) }
    }
}
#[inline]
fn build(v: Vec<Entry>) -> Margins {
    if v.len() > 64 {
        Err(tree(v.into_iter()))
    } else {
        let mut d = VecDeque::from(v);
        d.shrink_to_fit();
        Ok(d)
    }
}

#[no_mangle]
fn finish_small(v: &mut [Entry], start: usize, token: &&()) {
    small(v, start, token)
}
