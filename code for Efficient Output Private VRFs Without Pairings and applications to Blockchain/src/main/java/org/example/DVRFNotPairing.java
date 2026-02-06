package org.example;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;


public class DVRFNotPairing {
    private final hashToG1 hashToG1;
    private final NIZKWithoutPair nizkProof; // 单一的零知识证明对象
    private final SecureRandom random;
    private final BigInteger p;
    private final BigInteger g;
    private final BigInteger sk;

    public static BigInteger GenerateRandomBigInteger(int bitLength) {
        SecureRandom random = new SecureRandom();
        return new BigInteger(bitLength, random);
    }

    public static BigInteger generatePrime(int bitLength) {
        SecureRandom random = new SecureRandom();
        BigInteger prime = BigInteger.probablePrime(bitLength, random);
        return prime;
    }

    public static void generateAndVerifyNIZKProofs(DKG.Result result, int n) {

        NIZKWithoutPair nizk = new NIZKWithoutPair(result.p);

        for (int i = 0; i < n; i++) {
           // System.out.println("\n--- Node " + (i + 1) + " ---");

            // ：vk_i = g1^{sk_i}
            var h = result.vk[i];
            var rho = result.skShares[i];


            // long startTime1 = System.nanoTime();
            NIZKWithoutPair.Proof proof = nizk.prove(h, rho, result.g1);
           // System.out.println("Proof c = " + proof.c);
           // System.out.println("Proof s = " + proof.s);


            boolean ok = nizk.verify(h, proof, result.g1);
           // System.out.println("Verification result: " + ok);
            // long endTime1 = System.nanoTime();
            //long duration1 = endTime1 - startTime1;
            //System.out.println("测速完成，nizk用时：" + duration1 + " nanoseconds");
        }
    }

    public DVRFNotPairing(BigInteger x) {
        this.random = new SecureRandom();


        this.p = generatePrime(512);
        this.hashToG1 = new hashToG1(p);//  512
        this.g = hashToG1.hashToG1(x);  //
        this.nizkProof = new NIZKWithoutPair(p);
        // KeyGen
        this.sk = new BigInteger(512, random).mod(p.subtract(BigInteger.ONE));  // 私钥
        //this.vk1 = g.modPow(sk, p);  // vk1 = g^sk mod p
    }
    public void RunDVRF(BigInteger x) {
        BigInteger h1x = hashToG1.hashToG1(x);
        BigInteger rho = generatePrime(100);
        BigInteger h1xRho = h1x.modPow(rho, p);

        int k = 256;  // 256
        int n = 100;
        int t = 7;
        int[] selectedIndices = {1, 2, 3, 4,5,6,7};

        // DKG
        long startTimeDKG = System.nanoTime();
        DKG dkg = new DKGtest();

        BigInteger[] selectedVK = new BigInteger[selectedIndices.length];
        BigInteger[] selectedSK = new BigInteger[selectedIndices.length];

        DKG.Result result = dkg.keygen(k, n, t, this.p, h1xRho, this.sk);

        for (int i = 0; i < selectedIndices.length; i++) {
            int nodeIndex = selectedIndices[i] - 1;
            selectedVK[i] = result.vk[nodeIndex];
            selectedSK[i] = result.skShares[nodeIndex];
        }
        generateAndVerifyNIZKProofs(result, selectedIndices.length);
        //System.out.println("\n===== NIZK Proof Test Completed =====");


        BigInteger[] recoveryVK = new BigInteger[t];
        int[] recoveryIndices = new int[t];
        for (int i = 0; i < t; i++) {
            recoveryVK[i] = selectedVK[i];
            recoveryIndices[i] = selectedIndices[i];
        }



        BigInteger restoredSecret = dkg.restoreSecretFromVK(recoveryVK, recoveryIndices, result.p);

        //BigInteger directRestoredSK = dkg.restoreSecretDirect(Arrays.copyOfRange(selectedSK, 0, t), recoveryIndices, result.p);
        BigInteger g1_sk = result.g1.modPow(result.originalSk, result.p);
        //BigInteger g1_sk_direct = result.g1.modPow(directRestoredSK, result.p);
        long endTimeDKG = System.nanoTime();
        long durationDKG = endTimeDKG - startTimeDKG;
        System.out.println("test，DKG time cost：" + durationDKG + "nanoseconds");


        BigInteger rho_ni = rho.modInverse(result.p.subtract(BigInteger.ONE));  // 计算 rho 的逆元 mod (p-1)
        BigInteger pi = g1_sk.modPow(rho_ni, result.p);
        BigInteger h1xsk = h1x.modPow(sk, result.p);


      //  }
        NIZKWithoutPair dkgNizkProof = new NIZKWithoutPair(result.p);
        NIZKWithoutPair.Proof Our_Verpi = dkgNizkProof.prove(pi, sk, h1x);

        //
        long startTimeDKGnizk = System.nanoTime();
        if (dkgNizkProof.verify(pi, Our_Verpi, h1x))
            System.out.println("suv！");
        else
            System.out.println("ff～");
        long endTimeDKGnizk = System.nanoTime();
        long durationDKGnizk = endTimeDKGnizk - startTimeDKGnizk;
        System.out.println("test，nizk time：" + durationDKGnizk + "nanoseconds");
    }


    public static void main(String[] args) {
        // x hash to G1
        long startTime = System.nanoTime();
        BigInteger x = GenerateRandomBigInteger(512);
        DVRFNotPairing OurScheme_main = new DVRFNotPairing(x);
        OurScheme_main.RunDVRF(x);
        long endTime = System.nanoTime();
        long duration = endTime - startTime;
        System.out.println("test time：" + duration + "nanoseconds");
        // 直接赋值参数，无需命令行输入
    }
}