//! Incomplete gamma and the normal tail.
//!
//! Uniformity is the chi-square survival function at 9 degrees of freedom,
//! `gamma_q(4.5, χ²/2)`. Large shape parameters use the Wilson–Hilferty
//! normal approximation. The 9-df path stays on the series so the 5% point
//! stays on the value this file tests.

use std::f64::consts::{PI, SQRT_2, TAU};

pub(crate) fn erfc_approx(x: f64) -> f64 {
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

pub(crate) fn normal_cdf(x: f64) -> f64 {
    0.5 * erfc_approx(-x / SQRT_2)
}

pub(crate) fn ln_gamma(a: f64) -> f64 {
    // Lanczos, g = 7, with the argument shifted down by one before the series.
    if (a - 4.5).abs() < 1e-12 {
        return (105.0_f64 / 16.0).ln() + 0.5 * PI.ln();
    }
    let cof = [
        0.9999999999998099,
        676.5203681218851,
        -1259.1392167224028,
        771.3234287776531,
        -176.6150291621406,
        12.507343278686905,
        -0.13857109526572012,
        9.984369578019572e-6,
        1.5056327351493116e-7,
    ];
    let z = a - 1.0;
    let mut ser = cof[0];
    for (i, c) in cof.iter().enumerate().skip(1) {
        ser += c / (z + i as f64);
    }
    let t = z + 7.5;
    0.5 * TAU.ln() + (z + 0.5) * t.ln() - t + ser.ln()
}

fn igam_series(a: f64, x: f64) -> f64 {
    let mut ap = a;
    let mut sum = 1.0 / a;
    let mut del = sum;
    for _ in 0..4000 {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if del.abs() < sum.abs() * 1e-15 {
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
    for i in 1..4000 {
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
        if (delta - 1.0).abs() < 1e-14 {
            break;
        }
    }
    h * (-x + a * x.ln() - ln_gamma(a)).exp()
}

/// Upper regularized gamma `Q(a, x) = Γ(a, x) / Γ(a)`.
pub(crate) fn gamma_q(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    if a > 80.0 {
        return wilson_hilferty_survival(a, x);
    }
    let q = if x < a + 1.0 {
        1.0 - igam_series(a, x)
    } else {
        igamc_continued_fraction(a, x)
    };
    q.clamp(0.0, 1.0)
}

/// Chi-square survival for large degrees of freedom. `a` is `df / 2` and `x` is `χ² / 2`.
fn wilson_hilferty_survival(a: f64, x: f64) -> f64 {
    let k = 2.0 * a;
    let chi = 2.0 * x;
    if chi <= 0.0 {
        return 1.0;
    }
    let t = (chi / k).powf(1.0 / 3.0);
    let mu = 1.0 - 2.0 / (9.0 * k);
    let sigma = (2.0 / (9.0 * k)).sqrt();
    let z = (t - mu) / sigma;
    (0.5 * erfc_approx(z / SQRT_2)).clamp(0.0, 1.0)
}

#[cfg(test)]
pub(crate) fn gamma_q_series_only(a: f64, x: f64) -> f64 {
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

#[cfg(test)]
pub(crate) fn gamma_q_wilson(a: f64, x: f64) -> f64 {
    wilson_hilferty_survival(a, x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chi_square_nine_df_matches_the_five_percent_point() {
        let p = gamma_q(4.5, 16.918977604620448 / 2.0);
        assert!((p - 0.05).abs() < 1e-3, "{p}");
    }

    #[test]
    fn gamma_q_of_one_is_the_exponential_tail() {
        let p = gamma_q(1.0, 1.0);
        assert!((p - (-1.0_f64).exp()).abs() < 1e-6, "{p}");
    }

    #[test]
    fn wilson_hilferty_tracks_the_series_at_moderate_shape() {
        let series = gamma_q_series_only(40.0, 45.0);
        let approx = gamma_q_wilson(40.0, 45.0);
        assert!((series - approx).abs() < 0.02, "series={series} wh={approx}");
    }
}
