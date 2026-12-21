fn frame_limits<K: Serialize>(values: &Vec<(&K, Vec<&K>)>) -> usize {
    let data = (Stamp(now()), ("quote\"control\tλ\n\\\0", values));
    let want = serde_json::to_vec(&data).unwrap();
    assert_eq!(
        serde_json::ser::format_items(&data).unwrap().as_bytes(),
        want
    );
    for limit in 0..=want.len() {
        let mut out = Short(buffer(limit), limit);
        let result = serde_json::Serializer::new(&mut out).frame_items(&data);
        assert_eq!(out.0, want[..limit]);
        if limit == want.len() {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().is_io());
        }
    }
    want.len() + 1
}

struct Stop(bool);
impl Serialize for Stop {
    fn serialize<S: serde::Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        if self.0 {
            return Err(serde::ser::Error::custom("interrupted"));
        }
        out.serialize_str("value")
    }
}

fn rejected(clock: Stop, list: &Vec<(&Stop, Vec<&Stop>)>) {
    let data = (clock, ("label", list));
    let mut normal = Vec::new();
    let mut direct = Vec::new();
    let expected = serde_json::to_writer(&mut normal, &data).unwrap_err();
    let actual = serde_json::Serializer::new(&mut direct)
        .frame_items(&data)
        .unwrap_err();
    assert_eq!(actual.to_string(), expected.to_string());
    assert_eq!(normal, direct);
    assert_eq!(
        serde_json::ser::format_items(&data)
            .unwrap_err()
            .to_string(),
        expected.to_string()
    );
}

#[test]
fn full_group_frames() {
    let a = Key([0; 32]);
    let b = Key([0xff; 32]);
    let items = [&a, &b, &a];
    let mut cases = 0;
    for n in 0..=items.len() {
        for m in 0..=items.len() {
            let rows = items[..n]
                .iter()
                .map(|&k| (k, items[..m].to_vec()))
                .collect();
            cases += frame_limits(&rows);
        }
    }
    println!("{cases} complete group output limits");
}
#[test]
fn failed_group_frames() {
    for pos in 0..7 {
        let x: [Stop; 6] = std::array::from_fn(|i| Stop(pos == i + 1));
        rejected(
            Stop(pos == 0),
            &vec![(&x[0], vec![&x[1], &x[2]]), (&x[3], vec![&x[4], &x[5]])],
        );
    }
}
