package org.example;


import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

public class DKGtest implements DKG {

    private final SecureRandom rnd = new SecureRandom();

    @Override
    public DKG.Result keygen(int k, int n, int t, BigInteger p, BigInteger g, BigInteger sk) {
        // 生成群生成元 g1（简单用 Zp* 群）
        BigInteger g1 = g;

        // 2. Shamir Share(sk)
        BigInteger[] sk_shares = shamirShare(sk, n, t, p);

        // 4. 每个节点的验证 key: vk_i = g1^{sk_i} mod p
        BigInteger[] vk = new BigInteger[n];
        for (int i = 0; i < n; i++) {
            vk[i] = g1.modPow(sk_shares[i], p);
        }

        return new DKG.Result(p, g1, sk_shares, vk, sk);
    }

    @Override
    public BigInteger restoreSecretFromVK(BigInteger[] vk, int[] indices, BigInteger p) {
        BigInteger restoredSecret = BigInteger.ONE;
        BigInteger pMinusOne = p.subtract(BigInteger.ONE);
        int t = vk.length;

        // 对每个节点的 g_1^{sk_i} 进行拉格朗日插值
        for (int i = 0; i < t; i++) {
            BigInteger xi = BigInteger.valueOf(indices[i]);
            BigInteger vi = vk[i];  // g_1^{sk_i}

            // 计算拉格朗日基多项式 l_i(0) = product_{j≠i} (0 - xj)/(xi - xj)
            // 在整数域中计算准确的系数值
            BigInteger numerator = BigInteger.ONE;
            BigInteger denominator = BigInteger.ONE;

            for (int j = 0; j < t; j++) {
                if (i != j) {
                    BigInteger xj = BigInteger.valueOf(indices[j]);
                    // 分子因子：(0 - xj)
                    numerator = numerator.multiply(BigInteger.ZERO.subtract(xj));
                    // 分母因子：(xi - xj)
                    denominator = denominator.multiply(xi.subtract(xj));
                }
            }

            // 确保分母为正数
            if (denominator.signum() < 0) {
                numerator = numerator.negate();
                denominator = denominator.negate();
            }

            // 约分分子和分母，确保分母能整除分子
            BigInteger gcd = numerator.gcd(denominator);
            numerator = numerator.divide(gcd);
            denominator = denominator.divide(gcd);

            // 检查分母是否为1（因为拉格朗日系数应该是整数）
            if (!denominator.equals(BigInteger.ONE)) {
                throw new RuntimeException("拉格朗日系数计算错误：分母不为1");
            }

            // 计算拉格朗日系数
            BigInteger lagrangeCoeff = numerator;

            // 使用拉格朗日系数计算恢复值，根据费马小定理将指数 mod (p-1)
            BigInteger exponent = lagrangeCoeff.mod(pMinusOne);
            restoredSecret = restoredSecret.multiply(vi.modPow(exponent, p)).mod(p);
        }

        return restoredSecret;
    }

    @Override
    public BigInteger restoreSecretDirect(BigInteger[] skShares, int[] indices, BigInteger p) {
        BigInteger restoredSecret = BigInteger.ZERO;

        // 对每个节点的份额进行拉格朗日插值
        for (int i = 0; i < skShares.length; i++) {
            BigInteger xi = BigInteger.valueOf(indices[i]);
            BigInteger si = skShares[i];
            BigInteger lagrangeCoeff = BigInteger.ONE;

            // 计算拉格朗日基多项式 l_i(0) = product_{j≠i} (0 - xj)/(xi - xj)
            for (int j = 0; j < skShares.length; j++) {
                if (i != j) {
                    BigInteger xj = BigInteger.valueOf(indices[j]);
                    // 分子部分：(0 - xj) mod p
                    BigInteger numerator = BigInteger.ZERO.subtract(xj).mod(p);
                    // 分母部分：(xi - xj) mod p
                    BigInteger denominator = xi.subtract(xj).mod(p);
                    // 计算 (numerator / denominator) mod p
                    BigInteger term = numerator.multiply(denominator.modInverse(p)).mod(p);
                    lagrangeCoeff = lagrangeCoeff.multiply(term).mod(p);
                }
            }

            // 使用拉格朗日系数计算恢复值
            BigInteger term = si.multiply(lagrangeCoeff).mod(p);
            restoredSecret = restoredSecret.add(term).mod(p);
        }

        return restoredSecret;
    }

    @Override
    public BigInteger generateRandomBigInteger(int bitLength) {
        SecureRandom random = new SecureRandom();
        return new BigInteger(bitLength, random);
    }

    /**
     * Shamir Secret Sharing: Share_{n,t,p}(secret)
     */
    private BigInteger[] shamirShare(BigInteger secret, int n, int t, BigInteger p) {
        // 创建多项式 f(x) = a0 + a1 x + ... + a_{t-1} x^{t-1}
        BigInteger[] coeff = new BigInteger[t];
        coeff[0] = secret; // a0 = secret
        for (int i = 1; i < t; i++) {
            coeff[i] = randomZp(p);
        }

        // 计算 shares[i] = f(i+1)
        BigInteger[] shares = new BigInteger[n];
        for (int i = 0; i < n; i++) {
            BigInteger x = BigInteger.valueOf(i + 1);
            BigInteger fx = BigInteger.ZERO;
            BigInteger xPow = BigInteger.ONE;

            for (int j = 0; j < t; j++) {
                fx = fx.add(coeff[j].multiply(xPow)).mod(p);
                xPow = xPow.multiply(x).mod(p);
            }
            shares[i] = fx;
        }

        return shares;
    }

    /**
     * Uniform sample from Zp
     */
    private BigInteger randomZp(BigInteger p) {
        BigInteger r;
        do {
            r = new BigInteger(p.bitLength(), rnd);
        } while (r.compareTo(BigInteger.ZERO) <= 0 || r.compareTo(p) >= 0);
        return r;
    }
}