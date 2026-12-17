        let key = format!("compute_{access}/{action}");
        let primary = match primary.as_ref().and_then(|m| threshold(m, &key)) {
            Some(v) => *v,
            None => 0.02,
        };
        let secondary = match secondary.as_ref().and_then(|m| threshold(m, &key)) {
            Some(v) => *v,
            None => match access {
                Access::Read => 0.5,
                Access::Write => 0.25,
            },
        };
