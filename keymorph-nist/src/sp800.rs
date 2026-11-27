//! The fifteen SP 800-22 Rev 1a procedures, one sequence at a time.
//!
//! Parameters are the assess.c defaults: block frequency M = 128, non-overlapping
//! templates m = 9 with the 148-template catalog and N = 8, overlapping template
//! m = 9 and M = 1032, approximate entropy m = 10, serial m = 16, linear
//! complexity M = 500. A procedure that cannot run on this length returns
//! `unavailable` rather than a p-value. Excursion rows are `None` when the
//! cycle count is below the suite's own floor; that is the suite's
//! "not applicable" for that sequence, not a skipped procedure.

use std::sync::OnceLock;

use crate::math::{erfc_approx, gamma_q, ln_gamma, normal_cdf};

pub const BLOCK_M: usize = 128;
pub const TEMPLATE_M: usize = 9;
pub const TEMPLATE_BLOCKS: usize = 8;
pub const OVERLAP_M: usize = 1032;
pub const OVERLAP_TEMPLATE: usize = 9;
pub const SERIAL_M: usize = 16;
pub const APEN_M: usize = 10;
pub const LINEAR_M: usize = 500;
pub const SPECTRAL_MIN_BITS: usize = 1024;
pub const UNIVERSAL_MIN_BITS: usize = 387_840;

const EXCURSION_STATES: [i32; 8] = [-4, -3, -2, -1, 1, 2, 3, 4];
const VARIANT_STATES: [i32; 18] = [-9, -8, -7, -6, -5, -4, -3, -2, -1, 1, 2, 3, 4, 5, 6, 7, 8, 9];

const EXCURSION_PI: [[f64; 6]; 5] = [
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    [0.5, 0.25, 0.125, 0.0625, 0.03125, 0.03125],
    [0.75, 0.0625, 0.046875, 0.03515625, 0.0263671875, 0.0791015625],
    [
        0.8333333333,
        0.02777777778,
        0.02314814815,
        0.01929012346,
        0.01607510288,
        0.0803755143,
    ],
    [
        0.875,
        0.015625,
        0.013671875,
        0.01196289063,
        0.0104675293,
        0.0732727051,
    ],
];

const UNIVERSAL_EXPECTED: [f64; 17] = [
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 5.2177052, 6.1962507, 7.1836656, 8.1764248, 9.1723243,
    10.170032, 11.168765, 12.168070, 13.167693, 14.167488, 15.167379,
];
const UNIVERSAL_VARIANCE: [f64; 17] = [
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 2.954, 3.125, 3.238, 3.311, 3.356, 3.384, 3.401, 3.410, 3.416,
    3.419, 3.421,
];

#[derive(Clone, Debug)]
pub struct Reading {
    pub name: &'static str,
    /// One entry per NIST partition of this procedure. `None` is a sequence
    /// the suite marks not applicable (excursions with too few cycles).
    pub columns: Vec<Option<f64>>,
    pub unavailable: Option<&'static str>,
}

pub fn read_sequence(bits: &[u8]) -> Vec<Reading> {
    vec![
        frequency(bits),
        block_frequency(bits),
        runs(bits),
        longest_run(bits),
        rank(bits),
        spectral(bits),
        non_overlapping(bits),
        overlapping(bits),
        universal(bits),
        linear_complexity(bits),
        serial(bits),
        approximate_entropy(bits),
        cumulative_sums(bits),
        random_excursions(bits),
        random_excursions_variant(bits),
    ]
}

fn one(name: &'static str, p: f64) -> Reading {
    Reading {
        name,
        columns: vec![Some(unit(p))],
        unavailable: None,
    }
}

fn missing(name: &'static str, why: &'static str) -> Reading {
    Reading {
        name,
        columns: Vec::new(),
        unavailable: Some(why),
    }
}

fn unit(p: f64) -> f64 {
    if !p.is_finite() {
        return 0.0;
    }
    p.clamp(0.0, 1.0)
}

fn frequency(bits: &[u8]) -> Reading {
    if bits.is_empty() {
        return missing("frequency", "empty bit string");
    }
    let ones = bits.iter().filter(|b| **b == 1).count() as f64;
    let s = (ones - (bits.len() as f64 - ones)).abs() / (bits.len() as f64).sqrt();
    one("frequency", erfc_approx(s / std::f64::consts::SQRT_2))
}

fn block_frequency(bits: &[u8]) -> Reading {
    let n = bits.len();
    let blocks = n / BLOCK_M;
    if blocks == 0 {
        return missing("block_frequency", "shorter than one block-frequency block");
    }
    let mut sum = 0.0;
    for block in 0..blocks {
        let mut ones = 0.0;
        let start = block * BLOCK_M;
        for bit in &bits[start..start + BLOCK_M] {
            ones += f64::from(*bit);
        }
        let diff = ones / BLOCK_M as f64 - 0.5;
        sum += diff * diff;
    }
    let chi = 4.0 * BLOCK_M as f64 * sum;
    one("block_frequency", gamma_q(blocks as f64 / 2.0, chi / 2.0))
}

fn runs(bits: &[u8]) -> Reading {
    if bits.len() < 100 {
        return missing("runs", "fewer than 100 bits");
    }
    let n = bits.len() as f64;
    let pi = bits.iter().filter(|b| **b == 1).count() as f64 / n;
    let tau = 2.0 / n.sqrt();
    if (pi - 0.5).abs() >= tau {
        return one("runs", 0.0);
    }
    let mut v = 1.0;
    for pair in bits.windows(2) {
        if pair[0] != pair[1] {
            v += 1.0;
        }
    }
    let num = (v - 2.0 * n * pi * (1.0 - pi)).abs();
    let den = 2.0 * (2.0 * n).sqrt() * pi * (1.0 - pi);
    one("runs", erfc_approx(num / den))
}

fn longest_run(bits: &[u8]) -> Reading {
    let n = bits.len();
    if n < 128 {
        return missing("longest_run", "fewer than 128 bits");
    }
    let (k, block, edges, pi): (usize, usize, &[i32], &[f64]) = if n < 6272 {
        (3, 8, &[1, 2, 3, 4], &[0.21484375, 0.3671875, 0.23046875, 0.1875])
    } else if n < 750_000 {
        (
            5,
            128,
            &[4, 5, 6, 7, 8, 9],
            &[0.1174035788, 0.242955959, 0.249363483, 0.17517706, 0.102701071, 0.112398847],
        )
    } else {
        (
            6,
            10_000,
            &[10, 11, 12, 13, 14, 15, 16],
            &[0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727],
        )
    };
    let blocks = n / block;
    if blocks == 0 {
        return missing("longest_run", "no complete longest-run block");
    }
    let mut nu = vec![0.0; k + 1];
    for b in 0..blocks {
        let mut run = 0i32;
        let mut longest = 0i32;
        for bit in &bits[b * block..(b + 1) * block] {
            if *bit == 1 {
                run += 1;
                if run > longest {
                    longest = run;
                }
            } else {
                run = 0;
            }
        }
        let bin = if longest <= edges[0] {
            0
        } else if longest >= edges[k] {
            k
        } else {
            (longest - edges[0]) as usize
        };
        nu[bin] += 1.0;
    }
    let mut chi = 0.0;
    let n_blocks = blocks as f64;
    for i in 0..=k {
        let diff = nu[i] - n_blocks * pi[i];
        chi += diff * diff / (n_blocks * pi[i]);
    }
    one("longest_run", gamma_q(k as f64 / 2.0, chi / 2.0))
}

fn rank(bits: &[u8]) -> Reading {
    let n = bits.len() / (32 * 32);
    if n == 0 {
        return missing("rank", "fewer than 1024 bits");
    }
    let (p32, p31, p30) = rank_probabilities();
    let mut f32 = 0.0;
    let mut f31 = 0.0;
    for k in 0..n {
        let r = rank32(&bits[k * 1024..(k + 1) * 1024]);
        if r == 32 {
            f32 += 1.0;
        } else if r == 31 {
            f31 += 1.0;
        }
    }
    let nf = n as f64;
    let f30 = nf - f32 - f31;
    let chi = (f32 - nf * p32).powi(2) / (nf * p32)
        + (f31 - nf * p31).powi(2) / (nf * p31)
        + (f30 - nf * p30).powi(2) / (nf * p30);
    one("rank", (-chi / 2.0).exp())
}

fn rank_probabilities() -> (f64, f64, f64) {
    fn product(rows: i32) -> f64 {
        let mut product = 1.0;
        for i in 0..rows {
            let num = (1.0 - 2.0_f64.powi(i - 32)) * (1.0 - 2.0_f64.powi(i - 32));
            let den = 1.0 - 2.0_f64.powi(i - rows);
            product *= num / den;
        }
        let exp = rows * (64 - rows) - 32 * 32;
        2.0_f64.powi(exp) * product
    }
    let p32 = product(32);
    let p31 = product(31);
    (p32, p31, 1.0 - (p32 + p31))
}

fn rank32(bits: &[u8]) -> u32 {
    let mut rows = [0u32; 32];
    for (i, row) in rows.iter_mut().enumerate() {
        let mut word = 0u32;
        for j in 0..32 {
            word |= u32::from(bits[i * 32 + j]) << j;
        }
        *row = word;
    }
    let mut rank = 0u32;
    for col in 0..32 {
        let mask = 1u32 << col;
        let mut pivot = None;
        for r in rank as usize..32 {
            if rows[r] & mask != 0 {
                pivot = Some(r);
                break;
            }
        }
        let Some(pivot) = pivot else { continue };
        rows.swap(rank as usize, pivot);
        for r in 0..32 {
            if r != rank as usize && rows[r] & mask != 0 {
                rows[r] ^= rows[rank as usize];
            }
        }
        rank += 1;
    }
    rank
}

fn spectral(bits: &[u8]) -> Reading {
    let n = bits.len();
    if n < SPECTRAL_MIN_BITS || !n.is_power_of_two() {
        return missing(
            "spectral",
            "spectral length must be a power of two of at least 1024 bits",
        );
    }
    let mut re = vec![0.0; n];
    let mut im = vec![0.0; n];
    for (i, bit) in bits.iter().enumerate() {
        re[i] = if *bit == 1 { 1.0 } else { -1.0 };
    }
    fft(&mut re, &mut im);
    let bound = (2.995732274 * n as f64).sqrt();
    let mut below = 0.0;
    for i in 0..n / 2 {
        let mag = (re[i] * re[i] + im[i] * im[i]).sqrt();
        if mag < bound {
            below += 1.0;
        }
    }
    let n_o = 0.95 * n as f64 / 2.0;
    let d = (below - n_o) / (n as f64 / 4.0 * 0.95 * 0.05).sqrt();
    one("spectral", erfc_approx(d.abs() / std::f64::consts::SQRT_2))
}

fn fft(re: &mut [f64], im: &mut [f64]) {
    let n = re.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let ang = -std::f64::consts::TAU / len as f64;
        let wlen_re = ang.cos();
        let wlen_im = ang.sin();
        let mut start = 0usize;
        while start < n {
            let mut wr = 1.0;
            let mut wi = 0.0;
            let half = len / 2;
            for k in 0..half {
                let i0 = start + k;
                let i1 = i0 + half;
                let vr = re[i1] * wr - im[i1] * wi;
                let vi = re[i1] * wi + im[i1] * wr;
                re[i1] = re[i0] - vr;
                im[i1] = im[i0] - vi;
                re[i0] += vr;
                im[i0] += vi;
                let next_wr = wr * wlen_re - wi * wlen_im;
                wi = wr * wlen_im + wi * wlen_re;
                wr = next_wr;
            }
            start += len;
        }
        len <<= 1;
    }
}

fn templates() -> &'static [u16] {
    static TEMPLATES: OnceLock<Vec<u16>> = OnceLock::new();
    TEMPLATES.get_or_init(|| {
        let text = include_str!("../templates/template9");
        let mut out = Vec::new();
        for line in text.lines() {
            let mut code = 0u16;
            let mut count = 0;
            for token in line.split_whitespace() {
                code = (code << 1) | u16::from(token == "1");
                count += 1;
            }
            if count == TEMPLATE_M {
                out.push(code);
            }
        }
        out
    })
}

pub fn template_count() -> usize {
    templates().len()
}

fn non_overlapping(bits: &[u8]) -> Reading {
    let n = bits.len();
    let block = n / TEMPLATE_BLOCKS;
    if block < TEMPLATE_M {
        return missing("non_overlapping_template", "block shorter than the template");
    }
    let catalog = templates();
    if catalog.len() != 148 {
        return missing("non_overlapping_template", "template catalog is not the 148-pattern file");
    }
    let lambda = (block - TEMPLATE_M + 1) as f64 / 512.0;
    let var = block as f64 * (1.0 / 512.0 - 17.0 / 262_144.0);
    if lambda <= 0.0 || var <= 0.0 {
        return missing("non_overlapping_template", "template mean or variance is not positive");
    }
    let std = var.sqrt();
    let mut chi = vec![0.0; catalog.len()];
    let mut hits: Vec<Vec<u32>> = vec![Vec::new(); 512];
    for b in 0..TEMPLATE_BLOCKS {
        for bucket in &mut hits {
            bucket.clear();
        }
        let start = b * block;
        let mut code = 0u16;
        for bit in &bits[start..start + TEMPLATE_M - 1] {
            code = (code << 1) | u16::from(*bit);
        }
        let last = block - TEMPLATE_M;
        for j in 0..=last {
            code = ((code << 1) | u16::from(bits[start + TEMPLATE_M - 1 + j])) & 0x1ff;
            hits[code as usize].push(j as u32);
        }
        for (index, template) in catalog.iter().enumerate() {
            let mut count = 0.0;
            let mut next = 0u32;
            for &pos in &hits[*template as usize] {
                if pos >= next {
                    count += 1.0;
                    next = pos + TEMPLATE_M as u32;
                }
            }
            let z = (count - lambda) / std;
            chi[index] += z * z;
        }
    }
    let columns = chi
        .into_iter()
        .map(|value| Some(unit(gamma_q(TEMPLATE_BLOCKS as f64 / 2.0, value / 2.0))))
        .collect();
    Reading {
        name: "non_overlapping_template",
        columns,
        unavailable: None,
    }
}

fn overlap_probability(u: i32, eta: f64) -> f64 {
    if u == 0 {
        return (-eta).exp();
    }
    let mut sum = 0.0;
    for l in 1..=u {
        let term = -eta - f64::from(u) * std::f64::consts::LN_2
            + f64::from(l) * eta.ln()
            - ln_gamma(f64::from(l) + 1.0)
            + ln_gamma(f64::from(u))
            - ln_gamma(f64::from(l))
            - ln_gamma(f64::from(u - l) + 1.0);
        sum += term.exp();
    }
    sum
}

fn overlapping(bits: &[u8]) -> Reading {
    let blocks = bits.len() / OVERLAP_M;
    if blocks == 0 {
        return missing("overlapping_template", "shorter than one overlapping block of 1032 bits");
    }
    let lambda = (OVERLAP_M - OVERLAP_TEMPLATE + 1) as f64 / 512.0;
    let eta = lambda / 2.0;
    let mut pi = [0.0; 6];
    let mut sum = 0.0;
    for (i, slot) in pi.iter_mut().enumerate().take(5) {
        *slot = overlap_probability(i as i32, eta);
        sum += *slot;
    }
    pi[5] = 1.0 - sum;
    if pi.iter().any(|p| *p <= 0.0) {
        return missing("overlapping_template", "overlapping bin probability is not positive");
    }
    let mut nu = [0.0; 6];
    for b in 0..blocks {
        let start = b * OVERLAP_M;
        let mut ones = 0i32;
        let mut count = 0.0;
        for (j, bit) in bits[start..start + OVERLAP_M].iter().enumerate() {
            if *bit == 1 {
                ones += 1;
            } else {
                ones = 0;
            }
            if j + 1 >= OVERLAP_TEMPLATE && ones >= OVERLAP_TEMPLATE as i32 {
                count += 1.0;
            }
        }
        let bin = if count <= 4.0 { count as usize } else { 5 };
        nu[bin] += 1.0;
    }
    let mut chi = 0.0;
    let n_blocks = blocks as f64;
    for i in 0..6 {
        let diff = nu[i] - n_blocks * pi[i];
        chi += diff * diff / (n_blocks * pi[i]);
    }
    one("overlapping_template", gamma_q(2.5, chi / 2.0))
}

fn universal(bits: &[u8]) -> Reading {
    let n = bits.len();
    if n < UNIVERSAL_MIN_BITS {
        return missing("universal", "fewer than 387840 bits");
    }
    let mut l = 6usize;
    for (threshold, next) in [
        (904_960, 7),
        (2_068_480, 8),
        (4_654_080, 9),
        (10_342_400, 10),
        (22_753_280, 11),
        (49_643_520, 12),
        (107_560_960, 13),
        (231_669_760, 14),
        (496_435_200, 15),
        (1_059_061_760, 16),
    ] {
        if n >= threshold {
            l = next;
        }
    }
    let q = 10 * (1usize << l);
    let blocks = n / l;
    if blocks <= q {
        return missing("universal", "not enough blocks after the initialization segment");
    }
    let k = blocks - q;
    let c = 0.7 - 0.8 / l as f64
        + (4.0 + 32.0 / l as f64) * (k as f64).powf(-3.0 / l as f64) / 15.0;
    let sigma = c * (UNIVERSAL_VARIANCE[l] / k as f64).sqrt();
    if sigma <= 0.0 {
        return missing("universal", "universal sigma is not positive");
    }
    let mut table = vec![0i64; 1 << l];
    let mut sum = 0.0;
    for i in 1..=q + k {
        let base = (i - 1) * l;
        let mut dec = 0usize;
        for bit in &bits[base..base + l] {
            dec = (dec << 1) | usize::from(*bit);
        }
        if i > q {
            let gap = i as i64 - table[dec];
            sum += (gap as f64).log2();
        }
        table[dec] = i as i64;
    }
    let phi = sum / k as f64;
    let arg = (phi - UNIVERSAL_EXPECTED[l]).abs() / (std::f64::consts::SQRT_2 * sigma);
    one("universal", erfc_approx(arg))
}

fn linear_complexity(bits: &[u8]) -> Reading {
    let blocks = bits.len() / LINEAR_M;
    if blocks == 0 {
        return missing("linear_complexity", "shorter than one block of 500 bits");
    }
    let pi = [0.01047, 0.03125, 0.125, 0.5, 0.25, 0.0625, 0.020833];
    let mut nu = [0.0; 7];
    let sign_mean: f64 = if (LINEAR_M + 1) % 2 == 0 { -1.0 } else { 1.0 };
    let mean = LINEAR_M as f64 / 2.0 + (9.0 + sign_mean) / 36.0
        - (LINEAR_M as f64 / 3.0 + 2.0 / 9.0) / 2.0_f64.powi(LINEAR_M as i32);
    let sign_t: f64 = if LINEAR_M % 2 == 0 { 1.0 } else { -1.0 };
    for b in 0..blocks {
        let l = berlekamp_massey(&bits[b * LINEAR_M..(b + 1) * LINEAR_M]);
        let t = sign_t * (l as f64 - mean) + 2.0 / 9.0;
        let bin = if t <= -2.5 {
            0
        } else if t <= -1.5 {
            1
        } else if t <= -0.5 {
            2
        } else if t <= 0.5 {
            3
        } else if t <= 1.5 {
            4
        } else if t <= 2.5 {
            5
        } else {
            6
        };
        nu[bin] += 1.0;
    }
    let mut chi = 0.0;
    let n_blocks = blocks as f64;
    for i in 0..7 {
        let diff = nu[i] - n_blocks * pi[i];
        chi += diff * diff / (n_blocks * pi[i]);
    }
    one("linear_complexity", gamma_q(3.0, chi / 2.0))
}

pub(crate) fn berlekamp_massey(block: &[u8]) -> usize {
    let n = block.len();
    let mut c = vec![0u8; n];
    let mut b = vec![0u8; n];
    if n == 0 {
        return 0;
    }
    c[0] = 1;
    b[0] = 1;
    let mut l = 0usize;
    let mut m = -1isize;
    let mut n_index = 0usize;
    while n_index < n {
        let d = discrepancy(block, &c, n_index, l);
        if d == 1 {
            let t = c.clone();
            let span = n as isize - n_index as isize + m;
            let base = n_index as isize - m;
            for i in 0..span {
                let idx = (base + i) as usize;
                c[idx] ^= b[i as usize];
            }
            if l <= n_index / 2 {
                l = n_index + 1 - l;
                m = n_index as isize;
                b = t;
            }
        }
        n_index += 1;
    }
    l
}

fn discrepancy(s: &[u8], c: &[u8], n: usize, l: usize) -> u8 {
    // L stays at most n, and at this step L <= n, with n - i in range for i <= L
    // when L <= n. The BM invariant at the start of step n is L <= n.
    debug_assert!(l <= n && n < s.len() && c.len() == s.len());
    let mut d = s[n];
    let mut i = 1;
    while i <= l {
        d ^= c[i] & s[n - i];
        i += 1;
    }
    d
}

fn psi2(bits: &[u8], m: usize) -> f64 {
    if m == 0 {
        return 0.0;
    }
    let n = bits.len();
    let mut counts = vec![0u64; 1 << m];
    let mask = (1u32 << m) - 1;
    let mut window = 0u32;
    for bit in bits.iter().take(m - 1) {
        window = (window << 1) | u32::from(*bit);
    }
    for i in 0..n {
        let bit = bits[(i + m - 1) % n];
        window = ((window << 1) | u32::from(bit)) & mask;
        counts[window as usize] += 1;
    }
    let mut sum = 0.0;
    for count in counts {
        let c = count as f64;
        sum += c * c;
    }
    sum * f64::from(1u32 << m) / n as f64 - n as f64
}

fn serial(bits: &[u8]) -> Reading {
    let n = bits.len();
    let limit = n.ilog2().saturating_sub(2) as usize;
    if SERIAL_M == 0 || SERIAL_M >= limit {
        return missing("serial", "serial block length is outside the recommended range");
    }
    let psi_m = psi2(bits, SERIAL_M);
    let psi_1 = psi2(bits, SERIAL_M - 1);
    let psi_2 = psi2(bits, SERIAL_M - 2);
    let del1 = psi_m - psi_1;
    let del2 = psi_m - 2.0 * psi_1 + psi_2;
    let p1 = gamma_q(2.0_f64.powi((SERIAL_M as i32) - 2), del1 / 2.0);
    let p2 = gamma_q(2.0_f64.powi((SERIAL_M as i32) - 3), del2 / 2.0);
    Reading {
        name: "serial",
        columns: vec![Some(unit(p1)), Some(unit(p2))],
        unavailable: None,
    }
}

fn approximate_entropy(bits: &[u8]) -> Reading {
    let n = bits.len();
    let recommended = n.ilog2().saturating_sub(5) as usize;
    if APEN_M > recommended {
        return missing(
            "approximate_entropy",
            "approximate entropy block length exceeds the recommended range",
        );
    }
    let phi_m = phi(bits, APEN_M);
    let phi_next = phi(bits, APEN_M + 1);
    let apen = phi_m - phi_next;
    let chi = 2.0 * n as f64 * (std::f64::consts::LN_2 - apen);
    one(
        "approximate_entropy",
        gamma_q(2.0_f64.powi((APEN_M as i32) - 1), chi / 2.0),
    )
}

fn phi(bits: &[u8], m: usize) -> f64 {
    let n = bits.len();
    let mut counts = vec![0u64; 1 << m];
    let mask = (1u32 << m) - 1;
    let mut window = 0u32;
    for bit in bits.iter().take(m - 1) {
        window = (window << 1) | u32::from(*bit);
    }
    for i in 0..n {
        let bit = bits[(i + m - 1) % n];
        window = ((window << 1) | u32::from(bit)) & mask;
        counts[window as usize] += 1;
    }
    let mut sum = 0.0;
    let total = n as f64;
    for count in counts {
        if count > 0 {
            let c = count as f64;
            sum += c * (c / total).ln();
        }
    }
    sum / total
}

fn cumulative_sums(bits: &[u8]) -> Reading {
    if bits.is_empty() {
        return missing("cumulative_sums", "empty bit string");
    }
    let (z, zrev) = walk_extents(bits);
    Reading {
        name: "cumulative_sums",
        columns: vec![
            Some(unit(cusum_p(bits.len(), z))),
            Some(unit(cusum_p(bits.len(), zrev))),
        ],
        unavailable: None,
    }
}

fn walk_extents(bits: &[u8]) -> (i32, i32) {
    let mut s = 0i32;
    let mut sup = 0i32;
    let mut inf = 0i32;
    for &bit in bits {
        if bit == 1 {
            s += 1;
        } else {
            s -= 1;
        }
        if s > sup {
            sup = s;
        }
        if s < inf {
            inf = s;
        }
    }
    let z = sup.max(-inf);
    let zrev = (sup - s).max(s - inf);
    (z, zrev)
}

fn cusum_p(n: usize, z: i32) -> f64 {
    if z <= 0 {
        return 0.0;
    }
    let n_i = n as i32;
    let sqrt_n = (n as f64).sqrt();
    let zf = z as f64;
    let mut sum1 = 0.0;
    let mut k = ((-n_i) / z + 1) / 4;
    let end1 = (n_i / z - 1) / 4;
    while k <= end1 {
        let kf = k as f64;
        sum1 += normal_cdf(((4.0 * kf + 1.0) * zf) / sqrt_n);
        sum1 -= normal_cdf(((4.0 * kf - 1.0) * zf) / sqrt_n);
        k += 1;
    }
    let mut sum2 = 0.0;
    k = ((-n_i) / z - 3) / 4;
    let end2 = (n_i / z - 1) / 4;
    while k <= end2 {
        let kf = k as f64;
        sum2 += normal_cdf(((4.0 * kf + 3.0) * zf) / sqrt_n);
        sum2 -= normal_cdf(((4.0 * kf + 1.0) * zf) / sqrt_n);
        k += 1;
    }
    (1.0 - sum1 + sum2).clamp(0.0, 1.0)
}

fn excursion_floor(n: usize) -> f64 {
    (0.005 * (n as f64).sqrt()).max(500.0)
}

struct Walk {
    s: Vec<i32>,
    cycles: Vec<usize>,
    j: usize,
}

fn random_walk(bits: &[u8]) -> Walk {
    let n = bits.len();
    let mut s = vec![0i32; n];
    if n == 0 {
        return Walk { s, cycles: Vec::new(), j: 0 };
    }
    s[0] = if bits[0] == 1 { 1 } else { -1 };
    let mut cycles = Vec::new();
    for i in 1..n {
        s[i] = s[i - 1] + if bits[i] == 1 { 1 } else { -1 };
        if s[i] == 0 {
            cycles.push(i);
        }
    }
    let ended = s[n - 1] == 0;
    if !ended {
        cycles.push(n);
    } else if cycles.last().copied() != Some(n) {
        // The return index is already stored. J counts it.
    }
    let j = cycles.len();
    Walk { s, cycles, j }
}

fn random_excursions(bits: &[u8]) -> Reading {
    if bits.is_empty() {
        return missing("random_excursions", "empty bit string");
    }
    let walk = random_walk(bits);
    if (walk.j as f64) < excursion_floor(bits.len()) {
        return Reading {
            name: "random_excursions",
            columns: vec![None; 8],
            unavailable: None,
        };
    }
    let mut nu = [[0.0; 8]; 6];
    let mut start = 0usize;
    for (j, &stop) in walk.cycles.iter().enumerate() {
        let mut counter = [0u32; 8];
        for value in &walk.s[start..stop] {
            if (1..=4).contains(value) || (-4..=-1).contains(value) {
                let index = if *value < 0 { value + 4 } else { value + 3 };
                counter[index as usize] += 1;
            }
        }
        for (i, count) in counter.iter().enumerate() {
            if *count <= 4 {
                nu[*count as usize][i] += 1.0;
            } else {
                nu[5][i] += 1.0;
            }
        }
        start = if j + 1 == walk.j { stop } else { stop + 1 };
        if stop == bits.len() {
            break;
        }
    }
    let mut columns = Vec::with_capacity(8);
    let j = walk.j as f64;
    for (i, state) in EXCURSION_STATES.iter().enumerate() {
        let row = state.unsigned_abs() as usize;
        let mut chi = 0.0;
        for k in 0..6 {
            let expect = j * EXCURSION_PI[row][k];
            let diff = nu[k][i] - expect;
            chi += diff * diff / expect;
        }
        columns.push(Some(unit(gamma_q(2.5, chi / 2.0))));
    }
    Reading {
        name: "random_excursions",
        columns,
        unavailable: None,
    }
}

fn random_excursions_variant(bits: &[u8]) -> Reading {
    if bits.is_empty() {
        return missing("random_excursions_variant", "empty bit string");
    }
    let walk = random_walk(bits);
    if (walk.j as f64) < excursion_floor(bits.len()) {
        return Reading {
            name: "random_excursions_variant",
            columns: vec![None; 18],
            unavailable: None,
        };
    }
    let j = walk.j as f64;
    let mut columns = Vec::with_capacity(18);
    for state in VARIANT_STATES {
        let mut count = 0.0;
        for value in &walk.s {
            if *value == state {
                count += 1.0;
            }
        }
        let denom = (2.0 * j * (4.0 * f64::from(state.abs()) - 2.0)).sqrt();
        let p = erfc_approx((count - j).abs() / denom);
        columns.push(Some(unit(p)));
    }
    Reading {
        name: "random_excursions_variant",
        columns,
        unavailable: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn berlekamp_massey_matches_reference_blocks() {
        let cases = [
            ([0, 0, 1, 0, 1, 1, 1, 1].as_slice(), 5),
            ([0, 0, 1, 1, 0, 1, 1, 1].as_slice(), 5),
            (&[0u8; 32], 0),
            (&[1u8; 32], 1),
        ];
        for (block, expect) in cases {
            assert_eq!(berlekamp_massey(block), expect);
        }
        let alt: Vec<u8> = (0..32).map(|i| (i % 2) as u8).collect();
        assert_eq!(berlekamp_massey(&alt), 2);
    }

    #[test]
    fn template_catalog_has_the_official_148() {
        assert_eq!(template_count(), 148);
    }

    #[test]
    fn frequency_of_zeros_is_rejected_and_a_balance_is_not() {
        let zeros = vec![0u8; 256];
        let zero_p = frequency(&zeros).columns[0].unwrap();
        assert!(zero_p < 0.01, "{zero_p}");
        let mut mixed = vec![0u8; 256];
        for (i, bit) in mixed.iter_mut().enumerate() {
            *bit = (i % 2) as u8;
        }
        let mixed_p = frequency(&mixed).columns[0].unwrap();
        assert!(mixed_p > 0.01, "{mixed_p}");
    }

    #[test]
    fn all_ones_fail_the_spectral_test() {
        let bits = vec![1u8; 1024];
        let p = spectral(&bits).columns[0].unwrap();
        assert!(p < 0.01, "{p}");
    }

    #[test]
    fn rank_probabilities_match_the_published_thirds() {
        let (p32, p31, p30) = rank_probabilities();
        assert!((p32 - 0.2888).abs() < 1e-3, "{p32}");
        assert!((p31 - 0.5776).abs() < 1e-3, "{p31}");
        assert!((p30 - 0.1336).abs() < 1e-3, "{p30}");
    }

    #[test]
    fn overlap_probability_at_zero_is_the_exponential() {
        let p = overlap_probability(0, 1.0);
        assert!((p - (-1.0_f64).exp()).abs() < 1e-12, "{p}");
    }
}
