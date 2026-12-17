//! RE-012 #3911. Supply rows in the order presented to 0x477c6b0.
//! T represents the entire delay record. No field participates in equality.
pub fn collapse_runs<T>(rows: &mut Vec<(String, T)>) {
    rows.dedup_by(|incoming, retained| {
        if incoming.0 != retained.0 {
            return false;
        }
        std::mem::swap(incoming, retained);
        true
    });
}

/// For the observed insertion-sort path, including the trivial 0/1 cases.
/// Leave larger inputs untouched for the separate sort path.
pub fn small_report<T>(rows: &mut Vec<(String, T)>) -> Result<(), usize> {
    if rows.len() > 20 {
        return Err(rows.len());
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    collapse_runs(rows);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, n: u64) -> (String, [u64; 3]) {
        (name.to_owned(), [n, n.rotate_left(47), !n])
    }

    #[test]
    fn first_collision() {
        // Caller("a/b", 7) followed by Named("a:b:7") after rendering.
        let mut rows = vec![row("a:b:7", 99), row("a:b:7", 1)];
        let last_key = rows[1].0.as_ptr();
        collapse_runs(&mut rows);
        assert_eq!(rows, [row("a:b:7", 1)]);
        assert_eq!(rows[0].0.as_ptr(), last_key);
    }

    #[test]
    fn compacted_prefix() {
        let mut rows = vec![
            row("", 1),
            row("", 2),
            row("", 3),
            row("a", 4),
            row("a", 5),
            row("a\0", 6),
            row("aé", 7),
            row("aê", 8),
        ];
        collapse_runs(&mut rows);
        assert_eq!(
            rows,
            [
                row("", 3),
                row("a", 5),
                row("a\0", 6),
                row("aé", 7),
                row("aê", 8),
            ]
        );
    }

    #[test]
    fn adjacent_only() {
        let mut rows = vec![row("b", 1), row("a", 2), row("b", 3)];
        let original = rows.clone();
        collapse_runs(&mut rows);
        assert_eq!(rows, original);
        small_report(&mut rows).unwrap();
        assert_eq!(rows, [row("a", 2), row("b", 3)]);
    }

    #[test]
    fn dispatch() {
        for n in 0..=21 {
            let mut rows: Vec<_> = (0..n).map(|i| row("x", i)).collect();
            let original = rows.clone();
            match n {
                21 => {
                    assert_eq!(small_report(&mut rows), Err(21));
                    assert_eq!(rows, original);
                }
                _ => {
                    small_report(&mut rows).unwrap();
                    assert_eq!(rows, &original[n.saturating_sub(1) as usize..]);
                }
            }
        }
        let mut rows: Vec<_> = (0..130).map(|i| row(&(i / 2).to_string(), i)).collect();
        collapse_runs(&mut rows);
        assert_eq!(rows.len(), 65);
        assert!(rows
            .iter()
            .enumerate()
            .all(|(i, r)| r.1[0] == 2 * i as u64 + 1));
    }
}
