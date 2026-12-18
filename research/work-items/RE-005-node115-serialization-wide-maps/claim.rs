        if d.config.limit().is_some() {
            let limit = d.config.limit().unwrap();
            let bytes = n.checked_mul(stride).ok_or_else(|| DecodeError::LimitExceeded)?;
            d.bytes_read = d.bytes_read.checked_add(bytes).ok_or_else(|| DecodeError::LimitExceeded)?;
            if d.bytes_read > limit {
                return Err(DecodeError::LimitExceeded);
            }
        }
