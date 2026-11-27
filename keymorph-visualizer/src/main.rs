//! Write an HTML chart of a NIST run.
//!
//! The page states what the chart is not: not a proof of H1, H2, or L1, not
//! Theorem 5, and not a historical result. A fixture pass does not license the
//! successor sentence, and the reverse is also not a license. The input is the
//! pad, not English ciphertext and not signatures.

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: keymorph-visualizer <run-directory>");
        std::process::exit(2);
    };
    let path = std::path::Path::new(&dir).join("result.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| {
        eprintln!("no result: {err}");
        std::process::exit(1);
    });
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|err| {
        eprintln!("bad json: {err}");
        std::process::exit(1);
    });
    let pass = value.get("pass_recorded").and_then(|v| v.as_bool()).unwrap_or(false);
    let banner = if pass {
        "The suite did not reject this sample. Theorem 27 applies if H1–H4 hold. This chart is not that proof."
    } else {
        "A NIST pass is not recorded for this run."
    };
    let mut rows = String::new();
    if let Some(tests) = value.get("tests").and_then(|v| v.as_array()) {
        for test in tests {
            let name = test.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let p = test.get("p_value").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let width = (p.clamp(0.0, 1.0) * 240.0) as i64;
            rows.push_str(&format!(
                "<div class=\"row\"><span>{name}</span><svg width=\"260\" height=\"14\"><rect width=\"{width}\" height=\"14\" fill=\"#3d5a40\"/></svg><span>{p:.4}</span></div>\n"
            ));
        }
    }
    let html = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>KeyMorph NIST</title>\
<style>body{{font-family:sans-serif;max-width:46rem;margin:2rem}} .banner{{padding:1rem;background:#f4e1c1}} .row{{display:flex;gap:0.5rem;align-items:center}} span{{width:14rem}}</style></head>\
<body><p class=\"banner\">{banner}</p>\
<p>Not a proof of H1, H2, or L1. Not Theorem 5. Not a historical result. A pass on the 2015 fixture does not license a sentence about the successor pad, and a pass on the successor pad does not license a sentence about the 2015 fixture. The input is the pad.</p>\
{rows}</body></html>"
    );
    let out = std::path::Path::new(&dir).join("chart.html");
    std::fs::write(&out, html).unwrap();
    println!("{}", out.display());
}
