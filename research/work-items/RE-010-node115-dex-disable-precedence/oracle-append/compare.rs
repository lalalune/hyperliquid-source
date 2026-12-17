use dex_registry::registry::{oracle::*, RegistrationAssetStep};
use std::io::{self, Write};
fn main() {
    type State = Clearinghouse<()>;
    assert_eq!(std::mem::size_of::<[OracleLane; 3]>(), 96);
    let mut out = io::BufWriter::new(io::stdout().lock());
    for id in (0..20000).chain([u64::MAX, u64::MAX - 1615]) {
        let index = (id % 10000) as usize;
        let flags = (id / 4) % 8;
        let tag = [0, 1, 2, u64::MAX][id as usize % 4];
        let mut s = State::default();
        let empty = OracleLane {
            values: [0; 2],
            stamp: [0; 12],
        };
        let len = if flags & 4 == 0 { index } else { 0 };
        s.oracle = vec![[empty; 3]; len];
        if flags & 1 != 0 {
            s.tracked = Some(Default::default())
        }
        if flags & 2 != 0 {
            s.overrides = Some([(id, 7)].into())
        }
        let mut step = OracleStep {
            stamp: *b"abcdefghijkl",
            check_asset: |_: &State, _: &State| Ok::<_, ()>([tag, 55]),
            register_metadata: |_: &mut ()| Ok([id, !id]),
        };
        let res = step.apply(&mut s, [tag, 55]);
        let mut bytes = Vec::new();
        match res {
            Ok(pair) => {
                assert_eq!(pair, [id, !id]);
                for lane in s.oracle.last().unwrap() {
                    for x in lane.values {
                        bytes.extend(x.to_le_bytes())
                    }
                    bytes.extend(lane.stamp);
                }
            }
            Err(e) => assert_eq!(e, AppendError::IndexMismatch { index, len }),
        }
        writeln!(
            out,
            "{id} {tag} {flags} {len} {} {} {} {}",
            s.oracle.len(),
            s.tracked.is_some_and(|k| k.contains(&id)) as u8,
            s.overrides.map_or(0, |m| m[&id]),
            bytes.iter().map(|x| format!("{x:02x}")).collect::<String>()
        )
        .unwrap();
    }
}
