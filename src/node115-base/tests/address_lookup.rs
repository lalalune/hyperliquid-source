//! Node #115 address selection with synthetic responses only.
#[path = "support/address_inputs.rs"]
mod address_inputs;

use address_inputs::Scenario;
use node115_base::{address_lookup::addresses, host_ip_gates};
use std::panic::{AssertUnwindSafe, catch_unwind};

const A: &str = "192.0.2.1";
const B: &str = "192.0.2.10";

#[test]
fn successful_override_bypasses_even_the_first_query() {
    for text in ["", "not an address", "::1", A] {
        let mut s = Scenario::default();
        s.local = None;
        s.text = Some(text);
        assert_eq!(addresses(&mut s), ("N/A".into(), text.into()));
        assert_eq!(
            s.events,
            [
                "local".to_string(),
                "override root//override_public_ip_address".into(),
                format!("warning using override public ip address: {text}"),
            ]
        );
    }
}

#[test]
fn split_still_writes_and_visits_all_three_endpoints() {
    let mut s = Scenario::default();
    s.replies = [Some(B), Some(B), Some(A)];
    s.cached = Some(A);
    assert_eq!(addresses(&mut s), ("local text".into(), B.into()));
    assert_eq!(
        &s.events[2..],
        [
            "query ifconfig.me",
            "query api.ipify.org",
            "query icanhazip.com",
            "diagnostic multiple equivalence sets detected for public ip n_endpoints=3 ip_to_endpoints={\"192.0.2.1\": [\"icanhazip.com\"], \"192.0.2.10\": [\"ifconfig.me\", \"api.ipify.org\"]}\n",
            "store root//last_known_public_ip.json 192.0.2.10",
        ]
    );
}

#[test]
fn failure_of_every_query_reports_both_counts_and_cache_error() {
    let mut s = Scenario::default();
    assert_eq!(addresses(&mut s).1, "N/A");
    assert_eq!(
        &s.events[8..],
        [
            "diagnostic multiple equivalence sets detected for public ip n_endpoints=0 ip_to_endpoints={}\n",
            "diagnostic unable to query enough endpoints for public ip n_endpoints=0 ip_to_endpoints={}\n",
            "load root//last_known_public_ip.json",
            "critical unable to load last known public ip: unreadable",
        ]
    );
}

#[test]
fn two_distinct_answers_do_not_meet_the_pair_requirement() {
    let mut s = Scenario::default();
    s.replies = [Some(A), None, Some(B)];
    s.cached = Some("not an ip\n");
    assert_eq!(addresses(&mut s).1, "not an ip\n");
    assert!(
        !s.events
            .iter()
            .any(|e| e.contains("enough endpoints") || e.starts_with("store"))
    );
    assert_eq!(
        s.events.last().unwrap(),
        "critical falling back to last known public ip @@ [ip: \"not an ip\\n\"]"
    );
}

#[test]
fn parser_agrees_with_the_reconstructed_prefix_and_exhaustion_gate() {
    for text in [
        "",
        "0.0.0.0",
        "255.255.255.255",
        "255.255.255.2550",
        "192.0.2.1\n",
        "192.0.2.1x",
        "192.0.2.01",
        "256.0.0.1",
        "::1",
        "0.0.0.1",
        "0.0.0.١",
        "1.2.3.4\0",
    ] {
        let mut rest = text.as_bytes();
        let parsed = host_ip_gates::read_ipv4(&mut rest);
        let gate =
            host_ip_gates::admission(text.len() as u64, parsed.is_some() as u8, rest.len() as u64);
        let mut s = Scenario::default();
        s.replies = [Some(text); 3];
        let public = addresses(&mut s).1;
        let accepted = gate == host_ip_gates::Admission::Collect;
        assert_eq!(public, if accepted { text } else { "N/A" });
        assert_eq!(
            s.events.iter().filter(|e| e.starts_with("store")).count(),
            usize::from(accepted)
        );
    }
}

#[test]
fn failed_write_panics_without_reading_the_cache() {
    let mut s = Scenario::default();
    s.replies = [Some(B), None, Some(B)];
    s.write_fails = true;
    let error = catch_unwind(AssertUnwindSafe(|| addresses(&mut s))).unwrap_err();
    assert!(
        error
            .downcast_ref::<String>()
            .unwrap()
            .contains("cache write failed")
    );
    assert_eq!(
        s.events.last().unwrap(),
        "store root//last_known_public_ip.json 192.0.2.10"
    );
}
