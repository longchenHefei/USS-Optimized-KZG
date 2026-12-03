//! Wide-noise RLWE file-mask header from the revised USS construction.
//!
//! Each file stores one ciphertext over \(R_{Q_H}=\mathbb Z_{Q_H}[X]/(X^{N_H}+1)\)
//! with \(N_H=16384\) and \(Q_H=2^{256}-2719743\). The message is the Ring-LWR mask
//! \(\sigma\in R_q\) (and, after a rotation, \(\sigma+\delta\)), written into the first
//! \(N\) coefficients and scaled by \(S=2^{213}\). Secrets and encryption errors are
//! uniform in \(\{-1,0,1\}\). The key-switching key has \(D=64\) base-16 digits.
//!
//! KeyUp adds a fresh polynomial whose coefficients are uniform in \([-L,L]\),
//! \(L=2^{204}\), to the second ciphertext component. That term is rotation-local
//! noise, not a token field. Centered decoding still recovers the mask for
//! \(t\le 127\) rotations of one file version.

use rand::RngCore;

use crate::rlwr_ue::{self, N as BODY_N, Q as BODY_Q};

/// \(Q_H=2^{256}-C\).
const C: u64 = 2_719_743;
pub const NH: usize = 16384;
const SCALE_BITS: u32 = 213;
/// Wide-noise bound \(L=2^{\mathrm{WIDE\_BITS}}\).
const WIDE_BITS: u32 = 204;
const BASE_BITS: u32 = 4;
const DIGITS: usize = 64;
const BASE: u64 = 16;

/// Primitive \(2N_H\)-th root of unity modulo \(Q_H\), found as \(5^{(Q_H-1)/32768}\).
const PSI: Fe = Fe([
    16_246_940_117_178_350_062,
    7_826_339_830_569_867_591,
    5_558_553_800_846_020_993,
    9_365_042_859_719_318_245,
]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Fe(pub [u64; 4]);

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0]);

    fn from_u64(x: u64) -> Fe {
        Fe([x, 0, 0, 0])
    }

    fn geq_q(self) -> bool {
        // \(x\ge Q_H\) iff \(x+C\) overflows \(2^{256}\).
        let mut carry = C as u128;
        for limb in self.0 {
            let sum = limb as u128 + carry;
            carry = sum >> 64;
        }
        carry != 0
    }

    fn add(self, rhs: Fe) -> Fe {
        let (low, carry) = add_raw(self.0, rhs.0);
        let mut out = Fe(low);
        if carry || out.geq_q() {
            out = Fe(add_small(low, C).0);
        }
        out
    }

    fn neg(self) -> Fe {
        if self == Fe::ZERO {
            Fe::ZERO
        } else {
            // \(Q_H-x=(2^{256}-x)-C\).
            let not = [
                !self.0[0],
                !self.0[1],
                !self.0[2],
                !self.0[3],
            ];
            let (plus_one, c1) = add_small(not, 1);
            debug_assert!(!c1);
            let (minus_c, borrow) = sub_small_u64(plus_one, C);
            debug_assert!(!borrow);
            Fe(minus_c)
        }
    }

    fn sub(self, rhs: Fe) -> Fe {
        self.add(rhs.neg())
    }

    fn mul(self, rhs: Fe) -> Fe {
        let mut wide = [0u64; 8];
        for i in 0..4 {
            for j in 0..4 {
                let prod = (self.0[i] as u128) * (rhs.0[j] as u128);
                add_into(&mut wide, i + j, prod as u64);
                add_into(&mut wide, i + j + 1, (prod >> 64) as u64);
            }
        }
        reduce_512(wide)
    }

    fn shl(self, bits: u32) -> Fe {
        assert!(bits < 256);
        if self == Fe::ZERO || bits == 0 {
            return self;
        }
        let limbs = (bits / 64) as usize;
        let rem = bits % 64;
        let mut out = [0u64; 4];
        for i in 0..4 {
            if i < limbs {
                continue;
            }
            let src = i - limbs;
            out[i] = self.0[src] << rem;
            if rem != 0 && src > 0 {
                out[i] |= self.0[src - 1] >> (64 - rem);
            }
        }
        let fe = Fe(out);
        debug_assert!(!fe.geq_q(), "shifted message must stay below Q_H");
        fe
    }
}

fn add_raw(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = a[i] as u128 + b[i] as u128 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry != 0)
}

fn add_small(a: [u64; 4], extra: u64) -> ([u64; 4], bool) {
    let mut out = a;
    let mut carry = extra as u128;
    for limb in &mut out {
        let sum = *limb as u128 + carry;
        *limb = sum as u64;
        carry = sum >> 64;
        if carry == 0 {
            break;
        }
    }
    (out, carry != 0)
}

fn sub_small_u64(a: [u64; 4], extra: u64) -> ([u64; 4], bool) {
    let mut out = a;
    let mut borrow = extra as u128;
    for limb in &mut out {
        if *limb as u128 >= borrow {
            *limb = (*limb as u128 - borrow) as u64;
            borrow = 0;
            break;
        }
        let diff = (*limb as u128).wrapping_sub(borrow);
        *limb = diff as u64;
        borrow = 1;
    }
    (out, borrow != 0)
}

fn add_into(wide: &mut [u64; 8], idx: usize, val: u64) {
    let mut carry = val as u128;
    let mut k = idx;
    while carry > 0 {
        let sum = wide[k] as u128 + carry;
        wide[k] = sum as u64;
        carry = sum >> 64;
        k += 1;
        debug_assert!(k < 8 || carry == 0);
    }
}

/// `lo + hi·2^256 ≡ lo + hi·C` modulo `Q_H`.
fn reduce_512(wide: [u64; 8]) -> Fe {
    let mut lo = [wide[0], wide[1], wide[2], wide[3]];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = lo[i] as u128 + (wide[i + 4] as u128) * (C as u128) + carry;
        lo[i] = sum as u64;
        carry = sum >> 64;
    }
    // The leftover word is a multiple of \(2^{256}\), hence of \(C\), and is
    // added once. Any new overflow is folded the same way.
    while carry > 0 {
        let mut extra = carry * (C as u128);
        for limb in &mut lo {
            let sum = *limb as u128 + extra;
            *limb = sum as u64;
            extra = sum >> 64;
        }
        carry = extra;
    }
    let mut out = Fe(lo);
    if out.geq_q() {
        out = Fe(add_small(lo, C).0);
    }
    out
}

fn pow_fe(mut base: Fe, exp_limbs: [u64; 4]) -> Fe {
    let mut acc = Fe::ONE;
    for limb in exp_limbs {
        for bit in 0..64 {
            if (limb >> bit) & 1 == 1 {
                acc = acc.mul(base);
            }
            base = base.mul(base);
        }
    }
    acc
}

fn q_minus_2() -> [u64; 4] {
    // \(2^{256}-(C+2)\).
    let (low, borrow) = sub_small_u64([u64::MAX, u64::MAX, u64::MAX, u64::MAX], C + 1);
    debug_assert!(!borrow);
    low
}

struct Tables {
    psi: Vec<Fe>,
    psi_inv: Vec<Fe>,
    omega: Fe,
    omega_inv: Fe,
    ninv: Fe,
}

fn tables() -> &'static Tables {
    use std::sync::OnceLock;
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let exp = q_minus_2();
        let psi1 = PSI;
        let psi_inv1 = pow_fe(psi1, exp);
        let mut psi = vec![Fe::ZERO; NH];
        let mut psi_inv = vec![Fe::ZERO; NH];
        let mut p = Fe::ONE;
        let mut ip = Fe::ONE;
        for i in 0..NH {
            psi[i] = p;
            psi_inv[i] = ip;
            p = p.mul(psi1);
            ip = ip.mul(psi_inv1);
        }
        let omega = psi1.mul(psi1);
        let nh = Fe::from_u64(NH as u64);
        Tables {
            psi,
            psi_inv,
            omega,
            omega_inv: pow_fe(omega, exp),
            ninv: pow_fe(nh, exp),
        }
    })
}

fn bitrev(a: &mut [Fe]) {
    let n = a.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
}

fn ntt_cyclic(a: &mut [Fe], omega: Fe) {
    let n = a.len();
    bitrev(a);
    let mut len = 2;
    while len <= n {
        let wlen = pow_fe(omega, [ (n / len) as u64, 0, 0, 0 ]);
        for i in (0..n).step_by(len) {
            let mut w = Fe::ONE;
            for j in 0..len / 2 {
                let u = a[i + j];
                let v = a[i + j + len / 2].mul(w);
                a[i + j] = u.add(v);
                a[i + j + len / 2] = u.sub(v);
                w = w.mul(wlen);
            }
        }
        len <<= 1;
    }
}

fn twist_fwd(a: &[Fe]) -> Vec<Fe> {
    let t = tables();
    let mut b: Vec<Fe> = a
        .iter()
        .zip(t.psi.iter())
        .map(|(c, p)| c.mul(*p))
        .collect();
    ntt_cyclic(&mut b, t.omega);
    b
}

fn twist_inv(hat: &[Fe]) -> Vec<Fe> {
    let t = tables();
    let mut b = hat.to_vec();
    ntt_cyclic(&mut b, t.omega_inv);
    for (c, p) in b.iter_mut().zip(t.psi_inv.iter()) {
        *c = c.mul(t.ninv).mul(*p);
    }
    b
}

fn pointwise(a: &[Fe], s: &[Fe]) -> Vec<Fe> {
    a.iter().zip(s.iter()).map(|(x, y)| x.mul(*y)).collect()
}

fn mul_poly(a: &[Fe], b: &[Fe]) -> Vec<Fe> {
    twist_inv(&pointwise(&twist_fwd(a), &twist_fwd(b)))
}

fn add_poly(a: &[Fe], b: &[Fe]) -> Vec<Fe> {
    a.iter().zip(b.iter()).map(|(x, y)| x.add(*y)).collect()
}

fn sub_poly(a: &[Fe], b: &[Fe]) -> Vec<Fe> {
    a.iter().zip(b.iter()).map(|(x, y)| x.sub(*y)).collect()
}

fn uniform_poly(rng: &mut impl RngCore) -> Vec<Fe> {
    let mut a = vec![Fe::ZERO; NH];
    for x in &mut a {
        *x = loop {
            let mut buf = [0u8; 32];
            rng.fill_bytes(&mut buf);
            let mut limbs = [0u64; 4];
            for i in 0..4 {
                limbs[i] = u64::from_le_bytes(buf[8 * i..8 * i + 8].try_into().unwrap());
            }
            let fe = Fe(limbs);
            if !fe.geq_q() {
                break fe;
            }
        };
    }
    a
}

fn ternary(rng: &mut impl RngCore) -> Vec<Fe> {
    let mut a = vec![Fe::ZERO; NH];
    let mut buf = [0u8; 1];
    for x in &mut a {
        let trit = loop {
            rng.fill_bytes(&mut buf);
            if buf[0] < 255 {
                break buf[0] % 3;
            }
        };
        *x = match trit {
            0 => Fe::ZERO,
            1 => Fe::ONE,
            _ => Fe::ONE.neg(),
        };
    }
    a
}

fn scale_message(msg: &[u64]) -> Vec<Fe> {
    assert_eq!(msg.len(), BODY_N);
    let mut out = vec![Fe::ZERO; NH];
    for (i, coeff) in msg.iter().enumerate() {
        debug_assert!(*coeff < BODY_Q);
        out[i] = Fe::from_u64(*coeff).shl(SCALE_BITS);
    }
    out
}

/// Uniform in \([-L,L]\) with \(L=2^{204}\).
fn sample_wide_coeff(rng: &mut impl RngCore) -> Fe {
    // \(M=2L+1=2^{205}+1\). A 256-bit sample is reduced only when it lies in a
    // complete set of residues, which drops the top \(2^{205}-2^{51}+1\) values.
    let reject_add = [
        0xFFE0_0000_0000_0001u64,
        u64::MAX,
        u64::MAX,
        0x1FFF,
    ];
    loop {
        let mut buf = [0u8; 32];
        rng.fill_bytes(&mut buf);
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            limbs[i] = u64::from_le_bytes(buf[8 * i..8 * i + 8].try_into().unwrap());
        }
        let (_, overflow) = add_raw(limbs, reject_add);
        if overflow {
            continue;
        }
        return center_mod_wide(limbs);
    }
}

fn center_mod_wide(limbs: [u64; 4]) -> Fe {
    // Split at bit 205: \(r=\mathrm{hi}\cdot 2^{205}+\mathrm{lo}\), then
    // \(r\equiv \mathrm{lo}-\mathrm{hi}\pmod{2^{205}+1}\). `hi` fits in 51 bits.
    let hi = limbs[3] >> 13;
    let mut lo = limbs;
    lo[3] &= 0x1FFF;
    let lo_lt_hi = lo[1] == 0 && lo[2] == 0 && lo[3] == 0 && lo[0] < hi;
    let residue = if !lo_lt_hi {
        let (diff, borrow) = sub_u64_from_limbs(lo, hi);
        debug_assert!(!borrow);
        diff
    } else {
        // \(M-(\mathrm{hi}-\mathrm{lo})=2^{205}+1-(\mathrm{hi}-\mathrm{lo})\).
        let gap = hi - lo[0];
        let base = [1u64, 0, 0, 1u64 << 13];
        let (diff, borrow) = sub_small_u64(base, gap);
        debug_assert!(!borrow);
        diff
    };
    // residue is in \(0..=2L\). Map to \([-L,L]\).
    let l_limbs = [0, 0, 0, 1u64 << (WIDE_BITS - 192)];
    let (above, below) = sub_limbs(residue, l_limbs);
    if !below {
        let fe = Fe(above);
        debug_assert!(!fe.geq_q());
        fe
    } else {
        let (mag, borrow) = sub_limbs(l_limbs, residue);
        debug_assert!(!borrow);
        Fe(mag).neg()
    }
}

fn sub_u64_from_limbs(a: [u64; 4], extra: u64) -> ([u64; 4], bool) {
    sub_small_u64(a, extra)
}

fn sub_limbs(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let ai = a[i] as u128;
        let need = b[i] as u128 + borrow;
        if ai >= need {
            out[i] = (ai - need) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - need) as u64;
            borrow = 1;
        }
    }
    (out, borrow != 0)
}

fn round_scaled(phase: Fe) -> i128 {
    // Centered representative, then \(\lfloor(\tilde p + S/2)/S\rfloor\) with \(S=2^{213}\).
    // \((Q_H-1)/2=2^{255}-(C+1)/2\) and \((C+1)/2=1\,359\,872\).
    let (half_limbs, borrow) = sub_small_u64([0, 0, 0, 1u64 << 63], 1_359_872);
    debug_assert!(!borrow);
    let mut negative = false;
    for i in (0..4).rev() {
        if phase.0[i] != half_limbs[i] {
            negative = phase.0[i] > half_limbs[i];
            break;
        }
    }
    if !negative {
        shr_add(phase.0)
    } else {
        let mag = phase.neg();
        let half_scale = [0, 0, 0, 1u64 << 20];
        let (rest, mag_lt_half) = sub_limbs(mag.0, half_scale);
        if mag_lt_half {
            0
        } else {
            // \(-\lceil \mathrm{rest}/2^{213}\rceil=-\lfloor(\mathrm{rest}+2^{213}-1)/2^{213}\rfloor\).
            let (bumped, overflow) = add_raw(rest, [0, 0, 0, 1u64 << 21]);
            debug_assert!(!overflow);
            let (minus_one, borrow) = sub_small_u64(bumped, 1);
            debug_assert!(!borrow);
            -shr_plain(minus_one, 213)
        }
    }
}

fn shr_add(phase: [u64; 4]) -> i128 {
    // \((\mathrm{phase}+2^{212})\gg 213\). Honest non-negative centers stay below \(2^{256}\).
    let (sum, overflow) = add_raw(phase, [0, 0, 0, 1u64 << 20]);
    debug_assert!(!overflow);
    shr_plain(sum, 213)
}

fn shr_plain(limbs: [u64; 4], bits: u32) -> i128 {
    assert!(bits < 256);
    let limb = (bits / 64) as usize;
    let rem = bits % 64;
    let mut out = [0u64; 4];
    for i in 0..4 {
        let src = i + limb;
        if src >= 4 {
            break;
        }
        out[i] = limbs[src] >> rem;
        if rem != 0 && src + 1 < 4 {
            out[i] |= limbs[src + 1] << (64 - rem);
        }
    }
    // The rounded message is far below 2^63 for honest ciphertexts. Keep a wide
    // accumulator so a wrong ciphertext still reduces modulo q instead of panicking.
    let mut acc = 0i128;
    for i in (0..4).rev() {
        acc = (acc << 64) | (out[i] as i128);
    }
    acc
}

#[derive(Clone, PartialEq, Eq)]
pub struct HdrPk {
    pub(crate) a: Vec<Fe>,
    pub(crate) b: Vec<Fe>,
}

#[derive(Clone)]
pub struct HdrSk {
    pub(crate) s: Vec<Fe>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct HdrCt {
    pub(crate) c1: Vec<Fe>,
    pub(crate) c2: Vec<Fe>,
}

pub(crate) fn valid_ciphertext(ct: &HdrCt) -> bool {
    ct.c1.len() == NH
        && ct.c2.len() == NH
        && ct.c1.iter().chain(ct.c2.iter()).all(|x| !x.geq_q())
}

pub struct SwitchKey {
    pub parts: Vec<HdrCt>,
    /// Negacyclic NTT of each gadget ciphertext, reused for every file in the epoch.
    c1_ntt: Vec<Vec<Fe>>,
    c2_ntt: Vec<Vec<Fe>>,
}

fn encrypt_raw(pk: &HdrPk, raw: &[Fe], rng: &mut impl RngCore) -> HdrCt {
    let r = ternary(rng);
    let e1 = ternary(rng);
    let e2 = ternary(rng);
    let c1 = add_poly(&mul_poly(&pk.a, &r), &e1);
    let c2 = add_poly(&add_poly(&mul_poly(&pk.b, &r), &e2), raw);
    HdrCt { c1, c2 }
}

pub fn keygen(rng: &mut impl RngCore) -> (HdrSk, HdrPk) {
    let s = ternary(rng);
    let a = uniform_poly(rng);
    let e = ternary(rng);
    let b = add_poly(&mul_poly(&a, &s), &e);
    (HdrSk { s }, HdrPk { a, b })
}

/// Uniform mask secret in the body ring \(R_q\).
pub fn sample_sigma(rng: &mut impl RngCore) -> Vec<u64> {
    rlwr_ue::random_poly(rng)
}

pub fn encrypt(pk: &HdrPk, sigma: &[u64], rng: &mut impl RngCore) -> HdrCt {
    encrypt_raw(pk, &scale_message(sigma), rng)
}

pub fn decrypt(sk: &HdrSk, ct: &HdrCt) -> Vec<u64> {
    let prod = mul_poly(&ct.c1, &sk.s);
    let mut msg = vec![0u64; BODY_N];
    for i in 0..BODY_N {
        let phase = ct.c2[i].sub(prod[i]);
        let rounded = round_scaled(phase);
        msg[i] = rounded.rem_euclid(BODY_Q as i128) as u64;
    }
    msg
}

pub fn add(x: &HdrCt, y: &HdrCt) -> HdrCt {
    HdrCt {
        c1: add_poly(&x.c1, &y.c1),
        c2: add_poly(&x.c2, &y.c2),
    }
}

/// Add the rotation-local wide noise \(z\) onto the second component.
pub fn add_wide_noise(ct: &mut HdrCt, rng: &mut impl RngCore) {
    for coeff in &mut ct.c2 {
        *coeff = coeff.add(sample_wide_coeff(rng));
    }
}

pub fn switch_key(old: &HdrSk, new_pk: &HdrPk, rng: &mut impl RngCore) -> SwitchKey {
    let mut parts = Vec::with_capacity(DIGITS);
    let mut place = vec![Fe::ZERO; NH];
    let mut pow = Fe::ONE;
    let base = Fe::from_u64(BASE);
    for _ in 0..DIGITS {
        for j in 0..NH {
            place[j] = old.s[j].mul(pow);
        }
        parts.push(encrypt_raw(new_pk, &place, rng));
        pow = pow.mul(base);
    }
    let c1_ntt = parts.iter().map(|ct| twist_fwd(&ct.c1)).collect();
    let c2_ntt = parts.iter().map(|ct| twist_fwd(&ct.c2)).collect();
    SwitchKey {
        parts,
        c1_ntt,
        c2_ntt,
    }
}

fn digit_at(x: Fe, k: usize) -> u64 {
    let bit = k * BASE_BITS as usize;
    (x.0[bit / 64] >> (bit % 64)) & (BASE - 1)
}

pub fn keyswitch(ksk: &SwitchKey, ct: &HdrCt) -> HdrCt {
    // Σ_k d_k · ksk_k, accumulated in the NTT domain.
    let mut acc1 = vec![Fe::ZERO; NH];
    let mut acc2 = vec![Fe::ZERO; NH];
    let mut dig_poly = vec![Fe::ZERO; NH];
    for k in 0..DIGITS {
        for i in 0..NH {
            dig_poly[i] = Fe::from_u64(digit_at(ct.c1[i], k));
        }
        let dig_ntt = twist_fwd(&dig_poly);
        for i in 0..NH {
            acc1[i] = acc1[i].add(ksk.c1_ntt[k][i].mul(dig_ntt[i]));
            acc2[i] = acc2[i].add(ksk.c2_ntt[k][i].mul(dig_ntt[i]));
        }
    }
    let acc1 = twist_inv(&acc1);
    let acc2 = twist_inv(&acc2);
    let mut c1 = vec![Fe::ZERO; NH];
    for i in 0..NH {
        c1[i] = Fe::ZERO.sub(acc1[i]);
    }
    HdrCt {
        c1,
        c2: sub_poly(&ct.c2, &acc2),
    }
}

pub fn ct_bytes() -> usize {
    2 * NH * 32
}

pub fn ksk_bytes() -> usize {
    DIGITS * ct_bytes()
}

pub fn pk_bytes() -> usize {
    ct_bytes()
}

/// Body key \(s+\sigma\) in the Ring-LWR NTT domain.
pub fn combined_dem(dem: &rlwr_ue::Sk, sigma: &[u64]) -> rlwr_ue::Sk {
    rlwr_ue::add_sk(dem, &rlwr_ue::sk_from_poly(sigma))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn field_matches_known_products() {
        let cases = [
            (Fe([2, 0, 0, 0]), Fe([3, 0, 0, 0]), Fe([6, 0, 0, 0])),
            (
                Fe([
                    18_446_744_073_706_831_872,
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                ]),
                Fe([
                    18_446_744_073_706_831_872,
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                ]),
                Fe([1, 0, 0, 0]),
            ),
            (
                Fe([0, 0, 0, 256]),
                Fe([0, 68_719_476_736, 0, 0]),
                Fe([10_952_736_701_579_001_856, 2, 0, 0]),
            ),
        ];
        for (a, b, prod) in cases {
            assert_eq!(a.mul(b), prod);
            assert_eq!(a.add(b).sub(b), a);
        }
    }

    #[test]
    fn ntt_roundtrip_and_monomial() {
        let mut rng = StdRng::seed_from_u64(1);
        let a = uniform_poly(&mut rng);
        assert_eq!(twist_inv(&twist_fwd(&a)), a);

        let mut x = vec![Fe::ZERO; NH];
        x[1] = Fe::ONE;
        let ax = mul_poly(&a, &x);
        for i in 0..NH - 1 {
            assert_eq!(ax[i + 1], a[i]);
        }
        assert_eq!(ax[0], a[NH - 1].neg());
    }

    #[test]
    fn wide_noise_budget_matches_the_paper() {
        let nh = 16_384u128;
        let d = 64u128;
        let b0 = 2 * nh + 1;
        let t = 127u128;
        let b_t = b0 * (1 + t * (1 + 15 * d * nh));
        assert_eq!(b_t, 65_457_303_322_752);
        // t L = 127·2^204 < 2^211, and B_t < 2^46, so t L + B_t < 2^212 = S/2.
        assert!(b_t < (1u128 << 46));
        assert!(t < (1u128 << 8));
    }

    #[test]
    fn encrypt_decrypt_rotate_with_wide_noise() {
        let mut rng = StdRng::seed_from_u64(7);
        let (sk, pk) = keygen(&mut rng);
        let sigma = sample_sigma(&mut rng);
        let mut ct = encrypt(&pk, &sigma, &mut rng);
        assert_eq!(decrypt(&sk, &ct), sigma);

        let mut cur_sk = sk;
        let mut acc = sigma;
        for step in 0..3 {
            let (nsk, npk) = keygen(&mut rng);
            let ksk = switch_key(&cur_sk, &npk, &mut rng);
            let delta = sample_sigma(&mut rng);
            ct = add(&keyswitch(&ksk, &ct), &encrypt(&npk, &delta, &mut rng));
            add_wide_noise(&mut ct, &mut rng);
            for i in 0..BODY_N {
                acc[i] = (acc[i] + delta[i]) % BODY_Q;
            }
            assert_eq!(decrypt(&nsk, &ct), acc, "rotation {step}");
            cur_sk = nsk;
        }
    }
}
