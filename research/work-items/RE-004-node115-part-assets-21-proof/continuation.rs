// Compiled in the same module as the unchanged RE-010 parser.
#[test]
fn returning_reporter() {
    let mut checked = 0;
    let mut reports = 0;
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        // Separate expected events so parse() exposes the terminal result
        // even for cases where quantity() stops on the first diagnostic.
        let mut parts = line.rsplitn(3, ' ');
        let after = parts.next().unwrap();
        let events = parts.next().unwrap();
        let body = parts.next().unwrap();
        let (name, context, key, expected) = parse(&format!("{body} - {after}"));
        let Expected::Native(terminal) = expected else {
            continue;
        };
        let want: Vec<_> = events
            .split(',')
            .filter(|s| *s != "-")
            .map(|s| diagnostic_stop(s).unwrap())
            .collect();
        let mut observed = Vec::new();
        let result = node115_quantity_source::quantity_with_diagnostics(&context, key, |event| {
            observed.push(event)
        });
        assert_eq!(observed, want, "ordered reports in {name}");
        assert_eq!(result, terminal, "after reports in {name}");
        checked += 1;
        reports += observed.len();
    }
    assert_eq!((checked, reports), (570, 1070));
    println!("checked={checked} ordered_reports={reports}");
}
