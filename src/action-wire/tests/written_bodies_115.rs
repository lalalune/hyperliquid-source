//! Bodies that #115 writes at 0x36c5720 and reads at 0x38d96c0, for the actions
//! of RE-010-i3912-written-action-bodies.
use action_wire::user::SignedBody;
use std::collections::BTreeMap;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-010-i3912-written-action-bodies/vectors.tsv");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn written_bodies_match_the_target() {
    let mut wrong = BTreeMap::<(&str, &str), Vec<&str>>::new();
    let mut counts = [0; 2];
    for line in VECTORS.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let [name, _, input, tag, written, form] = f[..] else {
            panic!("columns: {line}");
        };
        let mut fail = |what| wrong.entry((name, what)).or_default().push(input);
        let mut body = vec![0];
        body.extend(hex(input));
        let read = SignedBody::decode(&body, true).ok().and_then(|b| b.named());
        counts[usize::from(tag == "0x1a2")] += 1;
        if tag != "0x1a2" {
            if read.is_some() {
                fail("accepted");
            }
            continue;
        }
        let named = hex(if form == "=" { input } else { form });
        if form == "=" && read.as_ref() != Some(&named) {
            fail(if read.is_some() { "read" } else { "refused" });
        }
        let written = hex(written);
        if SignedBody::write(&named).as_ref() != Some(&written) {
            fail("write");
        }
        let again = SignedBody::decode(&written, true).unwrap().named();
        if again != Some(named) {
            fail("read back");
        }
    }
    for (key, rows) in &wrong {
        println!(
            "{key:?} {} {}",
            rows.len(),
            &rows[0][..rows[0].len().min(500)]
        );
    }
    assert!(wrong.is_empty());
    println!("{counts:?}");
}

#[test]
fn validator_and_signer_variant_keys_follow_the_native_reader() {
    use action_wire::user::NamedAction;
    let vectors = include_str!(
        "../../../research/work-items/RE-010-i3912-validator-signer-selectors-115/forms.tsv"
    );
    let mut counts = [0; 2];
    for line in vectors.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let [kind, name, _, spelling, status, named, written] = fields[..] else {
            panic!("{line}")
        };
        let key = hex(spelling);
        let named = hex(named);
        let written = hex(written);
        let start = 7 + kind.len();
        let end = start + 1 + name.len();
        let accepted = status == "0x1a2";
        for source in [&named[..], &written[1..]] {
            assert_eq!(&source[start + 1..end], name.as_bytes());
            let action = [&source[..start], &key, &source[end..]].concat();
            let result = SignedBody::decode_form(0, &action, true)
                .ok()
                .and_then(|body| body.named());
            assert_eq!(result.as_ref(), accepted.then_some(&named), "{line}");
            assert_eq!(
                SignedBody::write(&action).as_ref(),
                accepted.then_some(&written),
                "{line}"
            );
            if action != named {
                assert!(NamedAction::parse(&action).is_none(), "{line}");
            }
            counts[usize::from(accepted)] += 1;
        }
    }
    assert_eq!(counts, [168, 120]);
}

#[test]
fn spot_variants_and_profile_fields_match_both_native_writers() {
    let vectors =
        include_str!("../../../research/work-items/RE-010-i3912-spot-profile-keys-115/forms.tsv");
    assert_eq!(compare_forms(vectors), [698, 647]);
}

#[test]
fn evm_user_modify_matches_both_native_writers() {
    let vectors =
        include_str!("../../../research/work-items/RE-010-i3912-evm-switch-115/forms.tsv");
    assert_eq!(compare_forms(vectors), [76, 34]);
}

#[test]
fn deposit_dusting_and_validator_rebalance_match_both_native_writers() {
    let vectors = include_str!(
        "../../../research/work-items/RE-010-i3912-deposit-dusting-rebalance-115/forms.tsv"
    );
    assert_eq!(compare_forms(vectors), [219, 285]);
}

#[test]
fn perp_registration_matches_both_native_writers() {
    let vectors =
        include_str!("../../../research/work-items/RE-010-i3912-perp-registration-115/forms.tsv");
    assert_eq!(compare_forms(vectors), [639, 805]);
}

#[test]
fn perp_deploy_selectors_and_margin_ids_match_both_native_writers() {
    let vectors =
        include_str!("../../../research/work-items/RE-010-i3912-hip3-deploy-names-115/forms.tsv");
    assert_eq!(compare_forms(vectors), [489, 353]);
}

#[test]
fn perp_deploy_coin_map_rejects_trailing_bytes() {
    // First setMarginTableIds vector of the coin-map forms: the map is the
    // whole value, so bytes after it must refuse like every other reader.
    let action = hex(
        "82a474797065aa706572704465706c6f79b17365744d617267696e5461626c6549647382a15a02a14102",
    );
    assert!(SignedBody::write(&action).is_some());
    for trailing in [&[0x00][..], &[0xc0][..], &[0x81, 0xa1, 0x42, 0x02][..]] {
        let mut padded = action.clone();
        padded.extend(trailing);
        assert_eq!(SignedBody::write(&padded), None, "{trailing:02x?}");
    }
}

#[test]
fn perp_deploy_coin_maps_match_both_native_writers() {
    let vectors =
        include_str!("../../../research/work-items/RE-010-i3912-perp-deploy-maps-115/forms.tsv");
    assert_eq!(compare_forms(vectors), [462, 327]);
}

fn compare_forms(vectors: &str) -> [usize; 2] {
    let mut counts = [0; 2];
    for line in vectors.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let [input, status, written, named] = fields[..] else {
            panic!("{line}")
        };
        let action = hex(input);
        let ok = status == "0x1a2";
        let result = SignedBody::decode_form(0, &action, true)
            .ok()
            .and_then(|body| body.named());
        assert_eq!(result, ok.then(|| hex(named)), "{line}");
        assert_eq!(
            SignedBody::write(&action),
            ok.then(|| hex(written)),
            "{line}"
        );
        counts[usize::from(ok)] += 1;
    }
    counts
}
