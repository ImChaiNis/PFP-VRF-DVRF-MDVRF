package org.example;

import java.math.BigInteger;

public class hashToG1 {
    private BigInteger p;  // 假设这是群 G1 的阶

    // 构造函数，用于传入 p 的值
    public hashToG1(BigInteger p) {
        this.p = p;
    }

    // hashToG1 方法
    public BigInteger hashToG1(BigInteger input) {
        // 这里使用简单的哈希算法，将输入映射到 G1 群元素
        byte[] inputBytes = input.toByteArray();
        BigInteger result = new BigInteger(inputBytes).mod(p);
        return result;
    }
}

