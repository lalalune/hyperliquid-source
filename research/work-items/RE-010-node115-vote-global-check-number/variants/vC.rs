    if text.len() > MAX_TEXT {
        return Err(Error::TooLong);
    }
    if number(text).is_ok_and(|value| value < 0.0) {
        return Err(Error::Negative);
    }
    Ok(())
