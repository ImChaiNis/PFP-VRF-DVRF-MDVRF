package org.example;

import java.math.BigInteger;
import java.security.SecureRandom;

public class RandomUtils {
    private static final SecureRandom random = new SecureRandom();

    // 生成一个指定 bit 长度的随机大整数
    public static BigInteger generateRandomBigInteger(int bitLength) {
        return new BigInteger(bitLength, random);
    }
}

