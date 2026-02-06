package org.example;

import java.math.BigInteger;

public interface DKG {
    /**
     * Keygen(1^k, n, t, p, g, sk) → (vk[], sk[])
     */
    Result keygen(int k, int n, int t, BigInteger p, BigInteger g, BigInteger sk);

    /**
     * 拉格朗日插值恢复指数空间中的秘密
     */
    BigInteger restoreSecretFromVK(BigInteger[] vk, int[] indices, BigInteger p);

    /**
     * 直接从份额恢复秘密（用于验证）
     */
    BigInteger restoreSecretDirect(BigInteger[] skShares, int[] indices, BigInteger p);

    /**
     * 生成指定比特长度的随机BigInteger
     */
    BigInteger generateRandomBigInteger(int bitLength);

    /**
     * 返回结构体
     */
    class Result {
        public BigInteger p, g1;
        public BigInteger[] skShares;  // sk_i
        //public BigInteger pk;          // g2^sk
        public BigInteger[] vk;        // g1^{sk_i}
        public BigInteger originalSk;  // 原始秘密 sk

        public Result(BigInteger p, BigInteger g1,
                      BigInteger[] skShares,  BigInteger[] vk, BigInteger originalSk) {
            this.p = p;
            this.g1 = g1;

            this.skShares = skShares;

            this.vk = vk;
            this.originalSk = originalSk;
        }
    }
}