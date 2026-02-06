package org.example;

import java.math.BigInteger;
import java.security.SecureRandom;

public class VRFNotPairing {
    private final SecureRandom random;  //
    private final BigInteger p;  //  p
    private final BigInteger g;  //
    private final BigInteger sk, vk1, vk2;  //
    private final NIZKWithoutPair nizkProof; //
    private final hashToG1 hashToG1;

    public VRFNotPairing(BigInteger x) {
        this.random = new SecureRandom();


        this.p = generatePrime(512);
        this.hashToG1 = new hashToG1(p);// 512  p
        this.g = hashToG1.hashToG1(x);  // 找到群的生成元 g
        this.nizkProof = new NIZKWithoutPair(p);
        // 生成私钥和公钥 KeyGen阶段
        this.sk = new BigInteger(512, random).mod(p.subtract(BigInteger.ONE));  // 私钥
        this.vk1 = g.modPow(sk, p);  // vk1 = g^sk mod p
        this.vk2 = g.modPow(sk, p);  // vk2 = g^sk mod p
    }

    public void runVRF(BigInteger x) {

        //long startTimehash = System.nanoTime();
       BigInteger h1x = hashToG1.hashToG1(x);
          // 初始化 nizkProof
       // long endTimehash = System.nanoTime();
        //long durationhash = endTimehash - startTimehash;
        //System.out.println("哈希测速完成，用时：" + durationhash + "nanoseconds");

        // 生成随机 rho 并计算 psi
        BigInteger rho = generatePrime(100);
        long startTimehashR = System.nanoTime();
        BigInteger h1x1 = hashToG1.hashToG1(x);
        BigInteger psi = h1x1.modPow(rho, p);  // psi = h1x^rho mod p
        long endTimehashR = System.nanoTime();
        long durationhashR = endTimehashR - startTimehashR;
        System.out.println("哈希指数R测速完成，用时：" + durationhashR + "nanoseconds");
        // 验证盲签名输入
        NIZKWithoutPair.Proof mu = nizkProof.prove(psi, rho,h1x);
        //System.out.println("这是hix" + h1x + "这是mu" + mu);

        // 验证零知识证明的结果
        long startTimeNIZKV = System.nanoTime();
        if (nizkProof.verify(psi, mu,h1x))
            System.out.println("验证成功！");
        else
            System.out.println("验证失败～");
        long endTimeNIZKV = System.nanoTime();
        long durationNIZKV = endTimeNIZKV - startTimeNIZKV;
        System.out.println("零知识证明测速完成，用时：" + durationNIZKV + "nanoseconds");
        // 制作盲y
        BigInteger Mangy = psi.modPow(sk, p);

        // 使用零知识证明替代双线性映射的做法
        NIZKWithoutPair.Proof Our_pi = nizkProof.prove(Mangy,sk,psi);



        // 去盲
        //long startTimeUnBlind = System.nanoTime();
        BigInteger rho_ni = rho.modInverse(p.subtract(BigInteger.ONE));  // 计算 rho 的逆元 mod (p-1)
        //long endTimeUnBlind = System.nanoTime();
        //long durationUnBlind = endTimeUnBlind - startTimeUnBlind;
        //System.out.println("去盲测速完成，用时：" + durationUnBlind + "nanoseconds");

        // 计算 (Mangy^rho)^(-1) mod p
        BigInteger pi = Mangy.modPow(rho_ni, p);

        //
        NIZKWithoutPair.Proof Our_Verpi = nizkProof.prove(pi, sk,h1x);

        //
        if (nizkProof.verify(pi, Our_Verpi,h1x))
            System.out.println("验证成功！");
        else
            System.out.println("验证失败～");
    }

//    private BigInteger hashToG1(BigInteger input) {
//        // 这里使用简单的哈希算法，将输入映射到 G1 群元素
//        byte[] inputBytes = input.toByteArray();
//        BigInteger result = new BigInteger(inputBytes).mod(p);
//        return result;
//    }

    public static BigInteger generatePrime(int bitLength) {
        SecureRandom random = new SecureRandom();
        BigInteger prime = BigInteger.probablePrime(bitLength, random);
        return prime;
    }

    private BigInteger findGenerator(BigInteger p) {

        return BigInteger.TWO.modPow(BigInteger.ONE, p);
    }

    public static BigInteger GenerateRandomBigInteger(int bitLength) {
        SecureRandom random = new SecureRandom();
        return new BigInteger(bitLength, random);
    }

    public static void main(String[] args) {
        long startTime = System.nanoTime();
        BigInteger x = GenerateRandomBigInteger(512);
        VRFNotPairing Ourscheme_Main = new VRFNotPairing(x);
        Ourscheme_Main.runVRF(x);
        long endTime = System.nanoTime();
        long duration = endTime - startTime;
        System.out.println("测速完成，用时：" + duration + "nanoseconds");
    }
}
