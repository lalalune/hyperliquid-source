//! Compare the compiled source with the interpreted status and destination maps.
//! Test-only ring construction preserves order, repeated keys and the count probes.
use super::*;
use std::collections::BTreeMap;

fn changes(spec: &str) -> Inputs {
    if let Some(("Z=-", n)) = spec.split_once('*') {
        let mut rows = vec![("A".to_owned(), None); n.parse().unwrap()];
        rows[0].0 = "Z".to_owned();
        return base::ring(rows);
    }
    base::ring(
        spec.split(',')
            .filter(|r| *r != "-")
            .map(|r| {
                let (name, value) = r.split_once('=').unwrap();
                (name.into(), (value != "-").then(|| value.to_owned()))
            })
            .collect(),
    )
}

#[test]
fn selected_vote_rows() {
    let meta = main_dex();
    let mut checked = 0;
    for line in include_str!("../RE-010-i3912-vote-oracle-maps-115/maps.tsv")
        .lines()
        .skip(1)
    {
        let fields: Vec<_> = line.split('\t').collect();
        let [word, spec, status, pmpo, pmep] = fields[..] else {
            panic!("{line}")
        };
        let mut map = match word {
            "122" => BTreeMap::from([(0, 42), (2, 33)]),
            "129" => BTreeMap::from([(0, 43), (2, 34)]),
            _ => panic!(),
        };
        let tag = match validate_prices(changes(spec), &meta) {
            Ok(entries) => {
                for (asset, px) in entries {
                    if let Some(px) = px {
                        map.insert(asset, px.get());
                    } else {
                        map.remove(&asset);
                    }
                }
                "0x1a2"
            }
            Err(L1Err::UnknownAssetName(_)) => "0x68",
            Err(L1Err::TooLong) => "0x158",
            Err(L1Err::Float) => "0xb0",
            Err(L1Err::BadPx) => "0xad",
            Err(e) => panic!("{e:?}"),
        };
        assert_eq!(tag, status, "{line}");
        let out = map
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            if out.is_empty() { "-" } else { &out },
            if word == "122" { pmpo } else { pmep },
            "{line}"
        );
        checked += 1;
    }
    assert_eq!(checked, 98);
}

// A name-first lookup would return UnknownAssetName before doing any arithmetic.
#[test]
#[should_panic(expected = "attempt to multiply with overflow")]
fn asset_encoding_precedes_name_equality() {
    let _ = lookup("missing", &overflowing_dex());
}
