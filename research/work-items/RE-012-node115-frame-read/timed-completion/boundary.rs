#[unsafe(export_name = "create")]
fn construct(mode: bool, threshold: f64, name: &str) -> Observer {
    assert!(mode);
    crate::log(format!("{name} {threshold}"));
    Observer {
        mode,
        body: [0; 588],
        secondary: None,
        weighted: false,
    }
}

#[unsafe(export_name = "update")]
fn observe(o: &mut Observer, n: u64, seconds: f64, _site: &Location) {
    assert!(o.mode && o.weighted);
    assert_eq!(n, 1);
    assert_eq!(o.secondary, Some(0.5));
    crate::log(seconds.to_string());
}
