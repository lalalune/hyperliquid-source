// RE-002 #3929. Model only the observed TCP slice guard and its diagnostic.
#[derive(Debug, PartialEq)]
enum Outcome {
    Span(usize, usize),
    Start(usize, usize),
    End(usize, usize),
}

fn guard(start: usize, request: usize, len: usize) -> (usize, Outcome) {
    let stored = request.min(4_000_000);
    let end = start.saturating_add(stored);
    let outcome = if end <= len {
        Outcome::Span(start, end - start)
    } else if start > len {
        Outcome::Start(start, len)
    } else {
        Outcome::End(end, len)
    };
    (stored, outcome)
}

#[test]
fn tcp_boundaries() {
    use Outcome::*;
    let max = usize::MAX;
    assert_eq!(guard(7, 0, 7), (0, Span(7, 0)));
    assert_eq!(guard(7, 1, 7), (1, End(8, 7)));
    assert_eq!(guard(8, 1, 7), (1, Start(8, 7)));
    assert_eq!(
        guard(3, 3_999_999, 4_000_002),
        (3_999_999, Span(3, 3_999_999))
    );
    assert_eq!(
        guard(3, 4_000_000, 4_000_002),
        (4_000_000, End(4_000_003, 4_000_002))
    );
    assert_eq!(guard(3, max, 4_000_003), (4_000_000, Span(3, 4_000_000)));
    assert_eq!(guard(max - 1, 2, max - 1), (2, End(max, max - 1)));
    assert_eq!(guard(max - 1, 2, max), (2, Span(max - 1, 1)));
}
