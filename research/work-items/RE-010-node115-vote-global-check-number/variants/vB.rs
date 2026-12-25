    if text.len() > MAX_TEXT {
        return Err(Error::TooLong);
    }
    match number(text) {
        Ok(value) if value < 0.0 => Err(Error::Negative),
        _ => Ok(()),
    }
