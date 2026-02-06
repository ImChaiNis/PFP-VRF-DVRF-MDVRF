package org.example;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.crypto.digests.SHA256Digest;

public class NIZKWithoutPair {

    private final SecureRandom random = new SecureRandom();
    private final BigInteger p;   // 群模数

    public NIZKWithoutPair(BigInteger p) {
        this.p = p;
    }

    /** ============ Prover ============ */
    public Proof prove(BigInteger h, BigInteger rho, BigInteger g) {

        BigInteger q = p.subtract(BigInteger.ONE); // group order

        // r <-- Zq
        BigInteger r = new BigInteger(q.bitLength(), random).mod(q.subtract(BigInteger.ONE)).add(BigInteger.ONE);

        // α = g^r mod p
        BigInteger alpha = g.modPow(r, p);

        // c <-- H(g || h || α)  (mod q)
        BigInteger c = hashToZp(g, h, alpha, q);

        // s = r + c*rho mod q
        BigInteger s = r.add(c.multiply(rho)).mod(q);

        return new Proof(c, s);
    }


    /** ============ Verifier ============ */
    public boolean verify(BigInteger h, Proof proof, BigInteger g) {

        BigInteger q = p.subtract(BigInteger.ONE);

        // s, c should be in Zq
        BigInteger c = proof.c;
        BigInteger s = proof.s;

        // h^{-c} = h^{q - c} mod p
        BigInteger hNegC = h.modPow(q.subtract(c), p);

        // α' = g^s * h^{-c} mod p
        BigInteger alphaCheck = g.modPow(s, p)
                .multiply(hNegC)
                .mod(p);

        // c' = H(g || h || α') mod q
        BigInteger c2 = hashToZp(g, h, alphaCheck, q);

        return c.equals(c2);
    }

    /** ============ Hash to Zp ============ */
    private static BigInteger hashToZp(BigInteger g, BigInteger h, BigInteger alpha, BigInteger p) {
        SHA256Digest digest = new SHA256Digest();
        byte[] input = concat(concat(g.toByteArray(), h.toByteArray()), alpha.toByteArray());
        digest.update(input, 0, input.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);

        return new BigInteger(1, out).mod(p);  // 映射到 Zp
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    private static BigInteger randomZp(BigInteger p) {
        BigInteger r;
        SecureRandom rnd = new SecureRandom();
        do {
            r = new BigInteger(p.bitLength(), rnd);
        } while (r.signum() <= 0 || r.compareTo(p) >= 0);
        return r;
    }

    /** ============ Proof Structure ============ */
    public static class Proof {
        public final BigInteger c;
        public final BigInteger s;

        public Proof(BigInteger c, BigInteger s) {
            this.c = c;
            this.s = s;
        }
    }
}
