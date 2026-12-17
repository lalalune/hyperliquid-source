// MIT. Independently authored model of the statically observed split-ring contract.
// This program executes no captured instructions.
type Key = [u8; 20];
type Value = [u8; 21];
#[derive(Clone, Copy, Debug, PartialEq)]
struct Row { key: Key, value: Value }
fn segment(rows: &[Row], key: &Key) -> Result<usize, usize> {
    if rows.is_empty() { return Err(0); }
    let (mut base, mut size) = (0, rows.len());
    while size > 1 {
        let half = size / 2;
        let mid = base + half;
        if rows[mid].key <= *key { base = mid; }
        size -= half;
    }
    match rows[base].key.cmp(key) {
        std::cmp::Ordering::Equal => Ok(base),
        std::cmp::Ordering::Less => Err(base + 1),
        std::cmp::Ordering::Greater => Err(base),
    }
}
fn lookup(rows: &[Row], head: usize, len: usize, key: &Key) -> Result<usize, usize> {
    if len == 0 { return Err(0); }
    let first = len.min(rows.len() - head);
    let second = len - first;
    if second != 0 {
        match rows[0].key.cmp(key) {
            std::cmp::Ordering::Equal => return Ok(first),
            std::cmp::Ordering::Less => return segment(&rows[..second], key).map(|i| first+i).map_err(|i| first+i),
            std::cmp::Ordering::Greater => (),
        }
    }
    segment(&rows[head..head+first], key)
}
fn key(n: usize, lane: usize) -> Key {
    let mut k = [0x55; 20]; k[lane] = n as u8; k
}
fn main() {
    let mut cases = 0u64;
    let mut replacements = 0u64;
    let mut seams = 0u64;
    for cap in [0,1,2,3,7,31,32,33,63,64,65,80] {
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                for lane in [0,9,19] {
                    let mut rows = vec![Row {key:[0xee;20],value:[0xcc;21]};cap];
                    for i in 0..len { rows[(head+i)%cap] = Row { key:key(2*i+1,lane),value:[i as u8;21] }; }
                    for q in 0..=2*len+1 {
                        let k = key(q,lane);
                        let pos = (0..len).find(|&i| rows[(head+i)%cap].key >= k).unwrap_or(len);
                        let expected = if pos < len && rows[(head+pos)%cap].key == k { Ok(pos) } else { Err(pos) };
                        let got = lookup(&rows,head,len,&k);
                        assert_eq!(got,expected,"cap={cap} head={head} len={len} lane={lane} q={q}");
                        if let Ok(i) = got {
                            // Writer contract: a hit replaces 21 bytes at 41*physical+20;
                            // no promotion on a hit, including len >= 64.
                            let mut changed = rows.clone();
                            let physical = if head+i >= cap {head+i-cap} else {head+i};
                            assert_eq!(physical,(head+i)%cap);
                            let old = changed[physical].value;
                            changed[physical].value = [0xa5;21];
                            assert_eq!(old,[i as u8;21]);
                            for j in 0..cap {
                                assert_eq!(changed[j].key,rows[j].key);
                                if j != physical { assert_eq!(changed[j],rows[j]); }
                            }
                            replacements += 1;
                            if head+len > cap && i == cap-head { seams += 1; }
                        }
                        cases += 1;
                    }
                }
            }
        }
    }
    println!("cases={cases} replacements={replacements} seam_hits={seams}");
}
