/^fn demote(.*{$/a\    eprintln!("D {length}");
/^        tree::consume_order(\&snapshot, |visit| {$/a\            match visit { tree::Visit::Row{node,height,slot,key,..} => eprintln!("R {node} {height} {slot} {key}"), tree::Visit::Release{node,size} => eprintln!("F {node} {size}") }
/^            if let Some(count) = next {$/i\            eprintln!("W {key}");
/^                active = count;$/a\                eprintln!("C {active}");
