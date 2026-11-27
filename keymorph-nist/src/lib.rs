//! SP 800-22 Rev 1a decision harness.
//!
//! A missing test, an empty bit string, or a legacy `BITS_NEEDED = 0` excursion
//! runner fails the process. This crate records what it actually ran. It does
//! not turn a skipped test into a pass.

pub const SIGNIFICANCE: f64 = 0.01;
pub const UNIFORMITY_FLOOR: f64 = 0.0001;

#[derive(Clone, Debug)]
pub struct SequenceReport {
    pub name: String,
    pub p_value: Option<f64>,
    pub passed: bool,
    pub applicable: bool,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct SuiteReport {
    pub bits: usize,
    pub sequences: usize,
    pub tests: Vec<SequenceReport>,
    pub pass_recorded: bool,
}

/// The 2015 analyzer constant. Using it as the runner is a failed process.
pub fn legacy_bits_needed_rejected(bits_needed: u64) -> Result<(), &'static str> {
    if bits_needed == 0 {
        Err("BITS_NEEDED = 0 is not a run")
    } else {
        Ok(())
    }
}

pub fn bits_msb(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 8);
    for byte in bytes {
        for shift in (0..8).rev() {
            out.push((byte >> shift) & 1);
        }
    }
    out
}

fn proportion_threshold(sequences: usize) -> f64 {
    let alpha = SIGNIFICANCE;
    let m = sequences as f64;
    (1.0 - alpha) - 3.0 * ((1.0 - alpha) * alpha / m).sqrt()
}

fn chi_uniform(p_values: &[f64]) -> f64 {
    if p_values.is_empty() {
        return 0.0;
    }
    let mut bins = [0usize; 10];
    for p in p_values {
        let mut bin = (*p * 10.0).floor() as usize;
        if bin > 9 {
            bin = 9;
        }
        bins[bin] += 1;
    }
    let expected = p_values.len() as f64 / 10.0;
    let mut chi = 0.0;
    for count in bins {
        let diff = count as f64 - expected;
        chi += diff * diff / expected;
    }
    // Survival function of chi-square with 9 degrees of freedom, series form.
    gamma_q(4.5, chi / 2.0)
}

fn ln_gamma(a: f64) -> f64 {
    // Γ(9/2) = 105/16 * sqrt(π). The uniformity test uses a = 4.5 only.
    if (a - 4.5).abs() < 1e-9 {
        return (105.0_f64 / 16.0).ln() + 0.5 * std::f64::consts::PI.ln();
    }
    // Lanczos approximation, sufficient for the integer shapes this file does not currently need.
    let cof = [
        676.5203681218851,
        -1259.1392167224028,
        771.3234287776531,
        -176.6150291621406,
        12.507343278686905,
        -0.13857109526572012,
        9.984369578019572e-6,
        1.5056327351493116e-7,
    ];
    let mut x = a;
    let mut tmp = a + 6.5;
    tmp = (x + 0.5) * tmp.ln() - tmp;
    let mut ser = 0.9999999999998099;
    for c in cof {
        x += 1.0;
        ser += c / x;
    }
    tmp + (std::f64::consts::TAU.sqrt() * ser / a).ln()
}

fn igam_series(a: f64, x: f64) -> f64 {
    let mut ap = a;
    let mut sum = 1.0 / a;
    let mut del = sum;
    for _ in 0..400 {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if del.abs() < sum.abs() * 1e-14 {
            break;
        }
    }
    sum * (-x + a * x.ln() - ln_gamma(a)).exp()
}

fn igamc_continued_fraction(a: f64, x: f64) -> f64 {
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / 1e-30;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..400 {
        let an = -(i as f64) * (i as f64 - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < 1e-30 {
            d = 1e-30;
        }
        c = b + an / c;
        if c.abs() < 1e-30 {
            c = 1e-30;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-12 {
            break;
        }
    }
    h * (-x + a * x.ln() - ln_gamma(a)).exp()
}

/// Upper regularized gamma Q(a, x). Uniformity uses a = 4.5 (chi-square, 9 df).
fn gamma_q(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    let q = if x < a + 1.0 {
        1.0 - igam_series(a, x)
    } else {
        igamc_continued_fraction(a, x)
    };
    q.clamp(0.0, 1.0)
}

fn erfc_approx(x: f64) -> f64 {
    // Abramowitz and Stegun 7.1.26.
    let t = 1.0 / (1.0 + 0.3275911 * x.abs());
    let p = t
        * (0.254829592
            + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let y = p * (-x * x).exp();
    if x >= 0.0 {
        y
    } else {
        2.0 - y
    }
}

pub fn monobit(bits: &[u8]) -> SequenceReport {
    if bits.is_empty() {
        return fail("frequency", "empty bit string");
    }
    let ones = bits.iter().filter(|b| **b == 1).count() as f64;
    let zeros = bits.len() as f64 - ones;
    let s = (ones - zeros).abs() / (bits.len() as f64).sqrt();
    let p = erfc_approx(s / 2.0_f64.sqrt());
    report("frequency", p, true)
}

pub fn runs(bits: &[u8]) -> SequenceReport {
    if bits.len() < 100 {
        return fail("runs", "fewer than 100 bits");
    }
    let n = bits.len() as f64;
    let pi = bits.iter().filter(|b| **b == 1).count() as f64 / n;
    let tau = 2.0 / n.sqrt();
    if (pi - 0.5).abs() >= tau {
        return report("runs", 0.0, true);
    }
    let mut v = 1.0;
    for pair in bits.windows(2) {
        if pair[0] != pair[1] {
            v += 1.0;
        }
    }
    let num = (v - 2.0 * n * pi * (1.0 - pi)).abs();
    let den = 2.0 * (2.0 * n).sqrt() * pi * (1.0 - pi);
    report("runs", erfc_approx(num / den), true)
}

fn report(name: &str, p: f64, applicable: bool) -> SequenceReport {
    SequenceReport {
        name: name.to_string(),
        p_value: Some(p),
        passed: applicable && p >= SIGNIFICANCE,
        applicable,
        detail: String::new(),
    }
}

fn fail(name: &str, detail: &str) -> SequenceReport {
    SequenceReport {
        name: name.to_string(),
        p_value: None,
        passed: false,
        applicable: false,
        detail: detail.to_string(),
    }
}

/// Run the tests this build implements. Any test not executed is a failure.
/// `pass_recorded` is true only when every executed decision passed and no
/// test was skipped. Callers must not treat a false record as a NIST pass.
pub fn run_suite(bytes: &[u8], sequences: usize) -> SuiteReport {
    let bits = bits_msb(bytes);
    if bits.is_empty() || sequences == 0 {
        return SuiteReport {
            bits: bits.len(),
            sequences,
            tests: vec![fail("suite", "empty input")],
            pass_recorded: false,
        };
    }
    let width = bits.len() / sequences;
    if width == 0 {
        return SuiteReport {
            bits: bits.len(),
            sequences,
            tests: vec![fail("suite", "sequence width is zero")],
            pass_recorded: false,
        };
    }
    let mut tests = Vec::new();
    for (name, func) in [
        ("frequency", monobit as fn(&[u8]) -> SequenceReport),
        ("runs", runs),
    ] {
        let mut p_values = Vec::new();
        let mut applicable = 0usize;
        let mut passed = 0usize;
        for seq in 0..sequences {
            let slice = &bits[seq * width..(seq + 1) * width];
            let result = func(slice);
            if result.applicable {
                applicable += 1;
                if result.passed {
                    passed += 1;
                }
                if let Some(p) = result.p_value {
                    p_values.push(p);
                }
            }
        }
        if applicable == 0 {
            tests.push(fail(name, "every sequence was inapplicable"));
            continue;
        }
        let proportion = passed as f64 / applicable as f64;
        let proportion_ok = proportion >= proportion_threshold(applicable);
        let uniformity = chi_uniform(&p_values);
        let uniformity_ok = uniformity >= UNIFORMITY_FLOOR;
        tests.push(SequenceReport {
            name: name.to_string(),
            p_value: Some(uniformity),
            passed: proportion_ok && uniformity_ok,
            applicable: true,
            detail: format!("proportion={proportion:.4} uniformity={uniformity:.6}"),
        });
    }
    // The other thirteen SP 800-22 tests are not executed by this function.
    // Leaving them out is a skip, and a skip fails the record.
    const REQUIRED: [&str; 15] = [
        "frequency",
        "block_frequency",
        "runs",
        "longest_run",
        "rank",
        "spectral",
        "non_overlapping_template",
        "overlapping_template",
        "universal",
        "linear_complexity",
        "serial",
        "approximate_entropy",
        "cumulative_sums",
        "random_excursions",
        "random_excursions_variant",
    ];
    for name in REQUIRED {
        if !tests.iter().any(|test| test.name == name) {
            tests.push(fail(name, "not executed"));
        }
    }
    let pass_recorded = tests.iter().all(|test| test.passed && test.applicable);
    SuiteReport {
        bits: bits.len(),
        sequences,
        tests,
        pass_recorded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_bits_do_not_pass() {
        let report = run_suite(&[], 1);
        assert!(!report.pass_recorded);
    }

    #[test]
    fn legacy_zero_bit_request_fails() {
        assert!(legacy_bits_needed_rejected(0).is_err());
    }

    #[test]
    fn chi_square_nine_df_matches_the_five_percent_point() {
        // chi-square survival at the 0.05 critical value, 9 degrees of freedom.
        let p = gamma_q(4.5, 16.918977604620448 / 2.0);
        assert!((p - 0.05).abs() < 1e-3, "{p}");
    }

    #[test]
    fn skipped_test_fails_the_record() {
        let report = run_suite(&[0u8; 64], 2);
        assert!(!report.pass_recorded);
        assert!(report.tests.iter().any(|test| test.detail == "not executed"));
    }
}
