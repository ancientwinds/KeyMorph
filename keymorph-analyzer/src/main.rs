//! Print one NIST run directory. A missing file is a failure, not a pass.

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: keymorph-analyzer <run-directory>");
        std::process::exit(2);
    };
    let path = std::path::Path::new(&dir).join("result.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("no result at {}: {err}", path.display());
            std::process::exit(1);
        }
    };
    let value: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("result is not json: {err}");
            std::process::exit(1);
        }
    };
    let pass = value.get("pass_recorded").and_then(|v| v.as_bool()).unwrap_or(false);
    println!("generator: {}", value.get("generator").and_then(|v| v.as_str()).unwrap_or("unknown"));
    println!("commit: {}", value.get("commit").and_then(|v| v.as_str()).unwrap_or("unknown"));
    println!("bits: {}", value.get("bits").and_then(|v| v.as_u64()).unwrap_or(0));
    println!("sequences: {}", value.get("sequences").and_then(|v| v.as_u64()).unwrap_or(0));
    if let Some(tests) = value.get("tests").and_then(|v| v.as_array()) {
        for test in tests {
            let name = test.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let p = test.get("p_value").and_then(|v| v.as_f64());
            let passed = test.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
            let detail = test.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            match p {
                Some(p) => println!("{name}: passed={passed} p={p:.6} {detail}"),
                None => println!("{name}: passed={passed} p=none {detail}"),
            }
        }
    }
    println!("pass_recorded: {pass}");
    if !pass {
        std::process::exit(1);
    }
}
