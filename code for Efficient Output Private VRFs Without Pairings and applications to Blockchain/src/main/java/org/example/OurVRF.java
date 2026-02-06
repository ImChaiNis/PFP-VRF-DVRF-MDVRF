package org.example;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.math.BigInteger;
import java.security.SecureRandom;


public class OurVRF {
    private final Pairing pairing;  // 双线性配对
    private final SecureRandom random;  // 随机数生成器
    private final Element g1, g2;  // 群生成元
    private final Element sk, vk1, vk2;  // 私钥和公钥
    private final NIZKProof nizkProof; // 零知识证明对象
    private final NIZKProofDvrf nizkProofDvrf;
    private final Element g;

    public OurVRF() {

            this.pairing = PairingFactory.getPairing("bn256.properties");
            this.random = new SecureRandom();

            this.g1 = pairing.getG1().newRandomElement().getImmutable();
            this.g2 = pairing.getG2().newRandomElement().getImmutable();

            //  KeyGen
            this.sk = pairing.getZr().newRandomElement();
            this.vk1 = g1.powZn(sk).getImmutable();
            this.vk2 = g2.powZn(sk).getImmutable();
            this.g = pairing.getG1().newRandomElement().getImmutable();
            this.nizkProof = new NIZKProof(pairing, g);
            this.nizkProofDvrf = new NIZKProofDvrf(pairing, g);
        }


    public void runVRF(BigInteger x) {
        // hash to G1
        long startTimehash = System.nanoTime();
        Element h1x = hashToG1(x);
        long endTimehash = System.nanoTime();
        long durationhash = endTimehash - startTimehash;
        System.out.println("哈希测速完成，用时：" + durationhash + "nanoseconds");
        // psi
        Element rho = pairing.getZr().newRandomElement();
        // psi = h1x^rho
        Element psi = h1x.powZn(rho).getImmutable();
        //System.out.println("rho: " + rho);
        //System.out.println(" psi: " + psi);


        // mu
        NIZKProof.Proof mu = nizkProof.KExpProve(h1x, psi, rho);
        //System.out.println("nizk：c = " + mu.getC() + ", s = " + mu.getS());

        //
        if (nizkProof.KExpVer(h1x,psi,mu))
            System.out.println("suc！");
        else
            System.out.println("ff～");
        // blind
        Element Mangy = psi.powZn(sk);


        NIZKProofDvrf.Proof Our_pi = nizkProofDvrf.EqProve(psi,g2,Mangy, vk2, sk);


        if (nizkProofDvrf.EqVer(psi,g2,Mangy, vk2, Our_pi))
            System.out.println("suc！");
        else
            System.out.println("ff～");



        Element rho_ni = rho.invert();

        //  (Mangy^rho)^(-1) mod p
        Element pi = Mangy.powZn(rho_ni);
        //Element pitest = h1x.duplicate().powZn(sk);



        NIZKProofDvrf.Proof Our_Verpi = nizkProofDvrf.EqProve(h1x,g2,pi, vk2, sk);


        if (nizkProofDvrf.EqVer(h1x,g2,pi, vk2, Our_Verpi))
            System.out.println("suc！");
        else
            System.out.println("ff～");
//        Element egg_h1x_vk2 = pairing.pairing(h1x, vk2);
//        Element egg_pi_g2 = pairing.pairing(pi,g2);
//        if (egg_h1x_vk2 .isEqual(egg_pi_g2))
//            System.out.println("suc");
//        else
//            System.out.println("ff～");


    }




    private Element hashToG1(BigInteger input) {

        byte[] inputBytes = input.toByteArray();
        Element element = pairing.getG1().newElement();
        long startTimehash1 = System.nanoTime();
        element.setFromHash(inputBytes, 0, inputBytes.length);
        long endtTimehash1 = System.nanoTime();
        long duratuinhaxi1 = endtTimehash1 - startTimehash1;
        System.out.println("hash test，time：" + duratuinhaxi1 + "nanoseconds");
        return element.getImmutable();
    }



    public static BigInteger generateRandomBigInteger(int bitLength) {
        SecureRandom random = new SecureRandom();

        return new BigInteger(bitLength, random);
    }


    public static void main(String[] args) {
        long startTime = System.nanoTime();
        OurVRF Ourscheme_Main = new OurVRF();
        BigInteger x = generateRandomBigInteger(512);
        Ourscheme_Main.runVRF(x);
        long endTime = System.nanoTime();
        long duration = endTime - startTime;
        System.out.println("test time：" + duration + "nanoseconds");
    }
}

