//! Agents, rules, factor-0 evolution, and the level fold.
//!
//! `wrap` is signed mod 256: `((n + 128) mod 256) - 128`, which is the low 8
//! bits read as an `i8`. On `Range(-128, 127)` that is what Java
//! `Utils.adjustNumber` returns for every value whose 32-bit intermediates do
//! not overflow. It is not floor division. A floor-division transcription of
//! the Java expression leaves the domain (`-200 → 312`).
//!
//! Rule sets are indexed by `level + 128`, not by the key byte.

use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const N: usize = 32;
pub const LEVELS: usize = 256;
const PENDING: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub destination: u8,
    pub impact: i8,
    pub delay: u8,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RuleSet {
    pub self_impact: i8,
    pub rules: [Rule; N],
}

#[derive(Clone, PartialEq, Eq)]
pub struct Agent {
    pub level: i8,
    pub pending_present: [u8; PENDING],
    pub pending_sum: [i32; PENDING],
    pub rules: Vec<RuleSet>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct State {
    pub agents: Vec<Agent>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("State(redacted)")
    }
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Agent(redacted)")
    }
}

impl Zeroize for Rule {
    fn zeroize(&mut self) {
        self.destination = 0;
        self.impact = 0;
        self.delay = 0;
    }
}

impl Zeroize for RuleSet {
    fn zeroize(&mut self) {
        self.self_impact = 0;
        for rule in &mut self.rules {
            rule.zeroize();
        }
    }
}

impl Zeroize for Agent {
    fn zeroize(&mut self) {
        self.level = 0;
        self.pending_present.zeroize();
        self.pending_sum.zeroize();
        for rules in &mut self.rules {
            rules.zeroize();
        }
    }
}

impl Zeroize for State {
    fn zeroize(&mut self) {
        for agent in &mut self.agents {
            agent.zeroize();
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Signed mod 256 into `-128..=127`.
pub fn wrap(number: i32) -> i8 {
    number as i8
}

/// Second in-tree implementation of the same fold, computed in `i64` so the
/// modulus is visible. Must agree with [`wrap`] on every `i32`, including
/// values where a floor-division port of the Java expression diverges.
pub fn wrap_signed_mod(number: i32) -> i8 {
    let shifted = (i64::from(number) + 128).rem_euclid(256);
    (shifted - 128) as i8
}

/// Index of the rule set selected by a level. Level `-1` is set 127, not 255.
pub fn rule_index(level: i8) -> usize {
    (i16::from(level) + 128) as usize
}

pub fn kappa(state: &State) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, agent) in state.agents.iter().enumerate().take(N) {
        out[i] = agent.level as u8;
    }
    out
}

/// One factor-0 step. No sine, no message factor. Order of agents does not
/// matter: every rule is selected from the level at the start of the step.
pub fn evolve_factor0(state: &mut State) {
    let mut extra = [[0i32; PENDING]; N];
    let mut extra_hit = [[false; PENDING]; N];
    let mut self_add = [0i32; N];
    for i in 0..N {
        let idx = rule_index(state.agents[i].level);
        let rules = &state.agents[i].rules[idx];
        self_add[i] = i32::from(rules.self_impact);
        for rule in &rules.rules {
            let dest = rule.destination as usize;
            let delay = rule.delay as usize;
            if dest >= N || delay >= PENDING {
                continue;
            }
            extra[dest][delay] = extra[dest][delay].wrapping_add(i32::from(rule.impact));
            extra_hit[dest][delay] = true;
        }
    }
    for i in 0..N {
        let mut level = i32::from(state.agents[i].level).wrapping_add(self_add[i]);
        for delay in 0..PENDING {
            if !extra_hit[i][delay] {
                continue;
            }
            if state.agents[i].pending_present[delay] == 0 {
                state.agents[i].pending_present[delay] = 1;
                state.agents[i].pending_sum[delay] = extra[i][delay];
            } else {
                state.agents[i].pending_sum[delay] = state.agents[i].pending_sum[delay]
                    .wrapping_add(extra[i][delay]);
            }
        }
        if state.agents[i].pending_present[0] != 0 {
            // A present slot whose sum is zero adds nothing. The flag is what
            // matters; a dirty sum behind present = 0 is not read.
            level = level.wrapping_add(state.agents[i].pending_sum[0]);
            state.agents[i].pending_present[0] = 0;
            state.agents[i].pending_sum[0] = 0;
        }
        for delay in 0..(PENDING - 1) {
            state.agents[i].pending_present[delay] = state.agents[i].pending_present[delay + 1];
            state.agents[i].pending_sum[delay] = state.agents[i].pending_sum[delay + 1];
        }
        state.agents[i].pending_present[PENDING - 1] = 0;
        state.agents[i].pending_sum[PENDING - 1] = 0;
        state.agents[i].level = wrap(level);
    }
}

/// Canonical dynamic encoding. `present = 0` contributes a zero sum, and a
/// zero sum is stored as absent, so two encoders of one semantic slot agree.
pub fn canonical_state_bytes(state: &State) -> Vec<u8> {
    let mut out = Vec::with_capacity(state.agents.len() * (1 + PENDING * 5 + LEVELS * (1 + N * 3)));
    for agent in &state.agents {
        out.push(agent.level as u8);
        for delay in 0..PENDING {
            let (present, sum) = canonical_pending(agent.pending_present[delay], agent.pending_sum[delay]);
            out.push(present);
            out.extend_from_slice(&sum.to_be_bytes());
        }
        for rules in &agent.rules {
            out.push(rules.self_impact as u8);
            for rule in &rules.rules {
                out.push(rule.destination);
                out.push(rule.impact as u8);
                out.push(rule.delay);
            }
        }
    }
    out
}

pub fn canonical_pending(present: u8, sum: i32) -> (u8, i32) {
    if present == 0 || sum == 0 {
        (0, 0)
    } else {
        (1, sum)
    }
}

pub fn fingerprint(state: &State) -> [u8; 32] {
    let bytes = canonical_state_bytes(state);
    let dig = Sha256::digest(&bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    out
}

fn sample_span<R: RngCore + ?Sized>(rng: &mut R, span: u32) -> u32 {
    let limit = u32::MAX - (u32::MAX % span);
    loop {
        let mut buf = [0u8; 4];
        rng.fill_bytes(&mut buf);
        let value = u32::from_le_bytes(buf);
        if value < limit {
            return value % span;
        }
    }
}

fn impact<R: RngCore + ?Sized>(rng: &mut R) -> i8 {
    let mag = sample_span(rng, 32) as i8 + 1;
    if sample_span(rng, 2) == 0 {
        -mag
    } else {
        mag
    }
}

impl State {
    pub fn generate<R: RngCore + CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut agents = Vec::with_capacity(N);
        for _ in 0..N {
            let mut level_byte = [0u8; 1];
            rng.fill_bytes(&mut level_byte);
            let mut rules = Vec::with_capacity(LEVELS);
            for _ in 0..LEVELS {
                let mut set = [Rule {
                    destination: 0,
                    impact: 1,
                    delay: 0,
                }; N];
                for rule in &mut set {
                    rule.destination = sample_span(rng, N as u32) as u8;
                    rule.impact = impact(rng);
                    rule.delay = sample_span(rng, PENDING as u32) as u8;
                }
                rules.push(RuleSet {
                    self_impact: impact(rng),
                    rules: set,
                });
            }
            agents.push(Agent {
                level: level_byte[0] as i8,
                pending_present: [0; PENDING],
                pending_sum: [0; PENDING],
                rules,
            });
        }
        Self { agents }
    }

    /// A small deterministic state for tests. Not a seed expander and not a
    /// product generator. Every rule set is identical and nonzero.
    pub fn crafted() -> Self {
        let rule = Rule {
            destination: 0,
            impact: 1,
            delay: 4,
        };
        let set = RuleSet {
            self_impact: 1,
            rules: [rule; N],
        };
        let agent = Agent {
            level: 0,
            pending_present: [0; PENDING],
            pending_sum: [0; PENDING],
            rules: vec![set; LEVELS],
        };
        // Distinct destinations so each agent posts somewhere in range.
        let mut agents = vec![agent; N];
        for (i, agent) in agents.iter_mut().enumerate() {
            for rules in &mut agent.rules {
                for (r, rule) in rules.rules.iter_mut().enumerate() {
                    rule.destination = ((i + r) % N) as u8;
                }
            }
        }
        Self { agents }
    }
}

#[cfg(test)]
mod wrap_tests {
    use super::*;

    #[test]
    fn wrap_matches_signed_mod_256() {
        let vectors = [
            (-128, -128),
            (127, 127),
            (0, 0),
            (57, 57),
            (-129, 127),
            (128, -128),
            (384, -128),
            (385, -127),
            (256, 0),
            (-200, 56),
            (300, 44),
            (1028, 4),
            (254, -2),
            (-384, -128),
            (-300, -44),
            (382, 126),
            (-256, 0),
            (i32::MIN, i32::MIN as i8),
            (i32::MAX, i32::MAX as i8),
        ];
        for (input, expect) in vectors {
            let got = wrap(input);
            assert_eq!(got, expect, "wrap({input})");
            assert!((-128..=127).contains(&i32::from(got)));
        }
        // Floor-division transcription of Utils.adjustNumber, which the
        // review checked: -200 → 312, outside the level domain.
        assert_eq!(floor_adjust(-200), 312);
        assert_ne!(i32::from(wrap(-200)), floor_adjust(-200));
        assert_eq!(wrap(-200), 56);
    }

    #[test]
    fn two_wrappers_agree_on_negative_sums() {
        let samples = [
            -300, -256, -200, -129, -128, -1, 0, 127, 128, 254, 300, 382, 384, 1028,
            i32::MIN, i32::MAX, -1000, 1000,
        ];
        for n in samples {
            assert_eq!(wrap(n), wrap_signed_mod(n), "{n}");
            assert!((-128..=127).contains(&i32::from(wrap(n))));
        }
    }

    fn floor_div(a: i32, b: i32) -> i32 {
        let mut q = a / b;
        let r = a % b;
        if r != 0 && (a < 0) != (b < 0) {
            q -= 1;
        }
        q
    }

    /// The Java expression with floor division instead of toward-zero division.
    fn floor_adjust(mut number: i32) -> i32 {
        let min = -128i32;
        let max = 127i32;
        let range_length = max - min + 1;
        if number > max {
            let shifted = number + min.abs();
            number = min + (shifted - (range_length * floor_div(shifted, range_length)));
        }
        if number < min {
            let diff = number - max;
            number = max + (diff - (range_length * floor_div(diff, range_length)));
        }
        number
    }
}
