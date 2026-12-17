//! Normal return paths of the buffered JsonRpcResult decoder at 0x1751380.
//! The three decoder calls and the concrete error representation remain external.

/// Try the two map decoders against one buffered input, in target order.
/// A capture error survives intact. A rejected variant's diagnostic is released
/// before the next attempt or construction of the combined diagnostic.
pub fn decode_result<C, T, E>(
    buffered: Result<C, E>,
    success: impl FnOnce(&C) -> Result<T, E>,
    error: impl FnOnce(&C) -> Result<T, E>,
    diagnostic: impl FnOnce(&'static str) -> E,
) -> Result<T, E> {
    let content = buffered?;
    match success(&content) {
        Ok(value) => return Ok(value),
        Err(rejected) => drop(rejected),
    }
    match error(&content) {
        Ok(value) => Ok(value),
        Err(rejected) => {
            drop(rejected);
            Err(diagnostic(
                "data did not match any variant of untagged enum JsonRpcResult",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_error_is_preserved() {
        let result = decode_result::<(), (), _>(
            Err(73),
            |_| unreachable!(),
            |_| unreachable!(),
            |_| unreachable!(),
        );
        assert_eq!(result, Err(73));
    }

    #[test]
    fn first_match_wins() {
        let result = decode_result(Ok(7), |v| Ok(*v), |_| Ok(9), |_| ());
        assert_eq!(result, Ok(7));
    }

    #[test]
    fn retry_reads_the_same_buffer() {
        let value = String::from("input");
        let original = value.as_ptr();
        let result = decode_result(
            Ok(value),
            |v| {
                assert_eq!(v.as_ptr(), original);
                Err(())
            },
            |v| Ok(v.as_ptr()),
            |_| unreachable!(),
        );
        assert_eq!(result, Ok(original));
    }
}
