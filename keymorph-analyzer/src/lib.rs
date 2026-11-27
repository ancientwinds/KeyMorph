//! Read one NIST `result.json` and say whether the record passed.
//!
//! A missing file, broken JSON, or `pass_recorded: false` is not a pass.

use serde_json::Value;

pub struct Summary {
    pub pass_recorded: bool,
    pub text: String,
}

pub fn summarize(json: &str) -> Result<Summary, String> {
    let value: Value = serde_json::from_str(json).map_err(|err| format!("result is not json: {err}"))?;
    let pass = value.get("pass_recorded").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut text = String::new();
    text.push_str(&format!(
        "generator: {}\n",
        value.get("generator").and_then(|v| v.as_str()).unwrap_or("unknown")
    ));
    text.push_str(&format!(
        "commit: {}\n",
        value.get("commit").and_then(|v| v.as_str()).unwrap_or("unknown")
    ));
    text.push_str(&format!(
        "bits: {}\n",
        value.get("bits").and_then(|v| v.as_u64()).unwrap_or(0)
    ));
    text.push_str(&format!(
        "sequences: {}\n",
        value.get("sequences").and_then(|v| v.as_u64()).unwrap_or(0)
    ));
    if let Some(tests) = value.get("tests").and_then(|v| v.as_array()) {
        for test in tests {
            let name = test.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let p = test.get("p_value").and_then(|v| v.as_f64());
            let passed = test.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
            let detail = test.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            match p {
                Some(p) => text.push_str(&format!("{name}: passed={passed} p={p:.6} {detail}\n")),
                None => text.push_str(&format!("{name}: passed={passed} p=none {detail}\n")),
            }
        }
    }
    text.push_str(&format!("pass_recorded: {pass}\n"));
    Ok(Summary {
        pass_recorded: pass,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_false_record_stays_false_and_is_still_printed() {
        let summary = summarize(
            r#"{"pass_recorded": false, "generator": "pad", "tests": [{"name": "frequency", "passed": false, "p_value": 0.5, "detail": "proportion=0.90"}]}"#,
        )
        .unwrap();
        assert!(!summary.pass_recorded);
        assert!(summary.text.contains("frequency: passed=false"));
        assert!(summary.text.contains("pass_recorded: false"));
    }

    #[test]
    fn a_missing_flag_is_not_a_pass() {
        let summary = summarize(r#"{"generator": "pad"}"#).unwrap();
        assert!(!summary.pass_recorded);
    }

    #[test]
    fn a_true_record_is_a_pass() {
        let summary = summarize(r#"{"pass_recorded": true, "bits": 8, "sequences": 1}"#).unwrap();
        assert!(summary.pass_recorded);
        assert!(summary.text.contains("bits: 8"));
    }

    #[test]
    fn broken_json_is_an_error() {
        assert!(summarize("not json").is_err());
    }
}
