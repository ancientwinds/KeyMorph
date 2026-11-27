//! Render one NIST run as HTML.
//!
//! The page states what the chart is not: not a proof of H1, H2, or L1, not
//! Theorem 5, and not a historical result. A fixture pass does not license the
//! successor sentence, and the reverse is also not a license. The input is the
//! pad, not English ciphertext and not signatures.

use serde_json::Value;

pub fn banner(pass_recorded: bool) -> &'static str {
    if pass_recorded {
        "The suite did not reject this sample. Theorem 27 applies if H1–H4 hold. This chart is not that proof."
    } else {
        "A NIST pass is not recorded for this run."
    }
}

pub fn render(json: &str) -> Result<String, String> {
    let value: Value = serde_json::from_str(json).map_err(|err| format!("bad json: {err}"))?;
    let pass = value.get("pass_recorded").and_then(|v| v.as_bool()).unwrap_or(false);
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
    let banner = banner(pass);
    Ok(format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>KeyMorph NIST</title>\
<style>body{{font-family:sans-serif;max-width:46rem;margin:2rem}} .banner{{padding:1rem;background:#f4e1c1}} .row{{display:flex;gap:0.5rem;align-items:center}} span{{width:14rem}}</style></head>\
<body><p class=\"banner\">{banner}</p>\
<p>Not a proof of H1, H2, or L1. Not Theorem 5. Not a historical result. A pass on the 2015 fixture does not license a sentence about the successor pad, and a pass on the successor pad does not license a sentence about the 2015 fixture. The input is the pad.</p>\
{rows}</body></html>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_record_does_not_use_the_pass_sentence() {
        let html = render(r#"{"pass_recorded": false, "tests": [{"name": "runs", "p_value": 0.2}]}"#).unwrap();
        assert!(html.contains("A NIST pass is not recorded for this run."));
        assert!(!html.contains("did not reject"));
        assert!(html.contains("Not Theorem 5"));
        assert!(html.contains(">runs<"));
    }

    #[test]
    fn a_pass_uses_the_allowed_sentence_and_still_denies_theorem_5() {
        let html = render(r#"{"pass_recorded": true}"#).unwrap();
        assert!(html.contains(banner(true)));
        assert!(html.contains("Not Theorem 5"));
        assert!(html.contains("Not a proof of H1"));
    }

    #[test]
    fn a_missing_flag_is_not_a_pass() {
        let html = render(r#"{}"#).unwrap();
        assert!(html.contains(banner(false)));
    }
}
