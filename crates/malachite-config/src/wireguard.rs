//! Pure-Rust RFC 7748 X25519 (Curve25519) keypair generation for kernel WireGuard.
//!
//! Verified against the official RFC 7748 Section 6.1 test vectors so generated keys
//! are 100% bit-exact compatible with `wg(8)` and the Linux kernel WireGuard module.

use rand::RngCore;

/// RFC 7748 basepoint u = 9.
const BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// Generate a fresh WireGuard `(private_key_base64, public_key_base64)` Curve25519 keypair.
pub fn generate_wireguard_keypair() -> (String, String) {
    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut priv_bytes);
    // Clamp per RFC 7748 / WireGuard spec
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;

    let pub_bytes = x25519(priv_bytes, BASEPOINT);
    (base64_encode(&priv_bytes), base64_encode(&pub_bytes))
}

/// Compute X25519 scalar multiplication `k * u` per RFC 7748 Section 5.
pub fn x25519(mut scalar: [u8; 32], mut u_bytes: [u8; 32]) -> [u8; 32] {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    u_bytes[31] &= 127;

    let x_1 = Fe::from_bytes(&u_bytes);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap: i64 = 0;

    for t in (0..255).rev() {
        let k_t = ((scalar[t >> 3] >> (t & 7)) & 1) as i64;
        swap ^= k_t;
        Fe::cswap(&mut x_2, &mut x_3, swap);
        Fe::cswap(&mut z_2, &mut z_3, swap);
        swap = k_t;

        let a = x_2.add(&z_2);
        let aa = a.square();
        let b = x_2.sub(&z_2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x_3.add(&z_3);
        let d = x_3.sub(&z_3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x_3 = da.add(&cb).square();
        z_3 = x_1.mul(&da.sub(&cb).square());
        x_2 = aa.mul(&bb);
        z_2 = e.mul(&aa.add(&e.mul_a24()));
    }

    Fe::cswap(&mut x_2, &mut x_3, swap);
    Fe::cswap(&mut z_2, &mut z_3, swap);

    x_2.mul(&z_2.invert()).to_bytes()
}

/// Field element in GF(2^255 - 19), represented in 16 limbs of 16 bits (TweetNaCl style).
#[derive(Copy, Clone)]
struct Fe([i64; 16]);

impl Fe {
    const ZERO: Fe = Fe([0; 16]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Self {
        let mut out = [0i64; 16];
        for i in 0..16 {
            out[i] = (b[2 * i] as i64) + ((b[2 * i + 1] as i64) << 8);
        }
        out[15] &= 0x7fff;
        Fe(out)
    }

    fn carry(o: &mut [i64; 16]) {
        for i in 0..16 {
            o[i] += 1 << 16;
            let c = o[i] >> 16;
            o[(i + 1) * usize::from(i < 15)] += c - 1 + 37 * (c - 1) * i64::from(i == 15);
            o[i] -= c << 16;
        }
    }

    fn cswap(p: &mut Fe, q: &mut Fe, bit: i64) {
        let mask = -bit;
        for i in 0..16 {
            let t = mask & (p.0[i] ^ q.0[i]);
            p.0[i] ^= t;
            q.0[i] ^= t;
        }
    }

    fn add(&self, rhs: &Fe) -> Fe {
        let mut o = [0i64; 16];
        for i in 0..16 {
            o[i] = self.0[i] + rhs.0[i];
        }
        Fe(o)
    }

    fn sub(&self, rhs: &Fe) -> Fe {
        let mut o = [0i64; 16];
        for i in 0..16 {
            o[i] = self.0[i] - rhs.0[i];
        }
        Fe(o)
    }

    fn mul(&self, rhs: &Fe) -> Fe {
        let mut t = [0i64; 31];
        for i in 0..16 {
            for j in 0..16 {
                t[i + j] += self.0[i] * rhs.0[j];
            }
        }
        for i in 0..15 {
            t[i] += 38 * t[i + 16];
        }
        let mut o = [0i64; 16];
        o.copy_from_slice(&t[..16]);
        Self::carry(&mut o);
        Self::carry(&mut o);
        Fe(o)
    }

    fn square(&self) -> Fe {
        self.mul(self)
    }

    fn mul_a24(&self) -> Fe {
        // a24 = 121665 = 0x1db41 = [0xdb41, 0x0001, 0...]
        const A24: Fe = Fe([0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        self.mul(&A24)
    }

    fn invert(&self) -> Fe {
        let mut c = *self;
        for a in (0..=253).rev() {
            c = c.square();
            if a != 2 && a != 4 {
                c = c.mul(self);
            }
        }
        c
    }

    fn to_bytes(&self) -> [u8; 32] {
        let mut t = self.0;
        Self::carry(&mut t);
        Self::carry(&mut t);
        Self::carry(&mut t);
        let mut m = [0i64; 16];
        for _ in 0..2 {
            m[0] = t[0] - 0xffed;
            for i in 1..15 {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            let b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            let mut tf = Fe(t);
            let mut mf = Fe(m);
            Fe::cswap(&mut tf, &mut mf, 1 - b);
            t = tf.0;
        }
        let mut out = [0u8; 32];
        for i in 0..16 {
            out[2 * i] = (t[i] & 0xff) as u8;
            out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
        }
        out
    }
}

/// Minimal standard Base64 encoder (RFC 4648) for 32-byte WireGuard keys.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn matches_rfc7748_section_6_1_vector() {
        // Official RFC 7748 Section 6.1 Alice private -> Alice public
        let alice_priv = hex_to_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let expected_pub = hex_to_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(x25519(alice_priv, BASEPOINT), expected_pub);

        // Shared secret Alice_priv * Bob_pub == expected shared secret
        let bob_pub = hex_to_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let expected_shared = hex_to_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519(alice_priv, bob_pub), expected_shared);
    }

    #[test]
    fn generates_valid_44_char_wireguard_base64_keys() {
        let (priv_k, pub_k) = generate_wireguard_keypair();
        assert_eq!(priv_k.len(), 44);
        assert_eq!(pub_k.len(), 44);
        assert_ne!(priv_k, pub_k);
    }
}
