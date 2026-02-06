package org.example;

import it.unisa.dia.gas.jpbc.Element;
//import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class PriDVRFMain {
    private final Pairing pairing;  // 双线性配对
    private final SecureRandom random;  // 随机数生成器
    private final Element g1, g2;  // 群生成元
    private final Element sk, vk1, vk2;  // 私钥和公钥
    private final NIZKProof nizkProof; // 零知识证明对象
    private final NIZKProofDvrf nizkProofDvrf;
    private final Element g;
    private final int n = 100;
    public PriDVRFMain() {

        this.pairing = PairingFactory.getPairing("bn256.properties");
        this.random = new SecureRandom();


        this.g1 = pairing.getG1().newRandomElement().getImmutable();
        this.g2 = pairing.getG2().newRandomElement().getImmutable();


        this.sk = pairing.getZr().newRandomElement();
        this.vk1 = g1.powZn(sk).getImmutable();
        this.vk2 = g2.powZn(sk).getImmutable();
        this.g = pairing.getG1().newRandomElement().getImmutable();
        this.nizkProof = new NIZKProof(pairing, g);
        this.nizkProofDvrf = new NIZKProofDvrf(pairing, g);
    }

    public static BigInteger GenerateRandomBigInteger(int bitLength) {
        SecureRandom random = new SecureRandom();
        return new BigInteger(bitLength, random);
    }

    public void runVRF(BigInteger x) {
        //  KeyGen
        List<Element> skset = new ArrayList<>();
        List<Element> vk = new ArrayList<>();
        Element pk = g2.duplicate().powZn(sk).getImmutable();
        for (int i = 1; i <= n; i++) {
            Element sk = pairing.getZr().newRandomElement();
            Element vki = g1.duplicate().powZn(sk).getImmutable();
            skset.add(sk);
            vk.add(vki);
        }

        Element h1x = hashToG1(x);
        System.out.println(" h1x: " + h1x);

        //  psi
        Element rho = pairing.getZr().newRandomElement();
        // psi = h1x^rho
        Element psi = h1x.powZn(rho).getImmutable();
        System.out.println(" rho: " + rho);
        System.out.println(" psi: " + psi);


        //  InpVer
        //  mu
        NIZKProof.Proof mu = nizkProof.KExpProve(h1x, psi, rho);



        if (nizkProof.KExpVer(h1x,psi,mu))
            System.out.println("ss！");
        else
            System.out.println("ff～");

        //*******************
        // Part.Eval

        Element Mangw = psi.powZn(skset.get(0));
        NIZKProofDvrf.Proof mu1 = nizkProofDvrf.EqProve(psi,g1,Mangw, vk.get(0), skset.get(0));

        //  PartPreVer
        if (nizkProofDvrf.EqVer(psi,g1,Mangw, vk.get(0), mu1))
            System.out.println("nizk suc！");
        else
            System.out.println("nizk ff～");


        Element AGGy = psi.powZn(sk);


        Element egg_AGGy_g_2 = pairing.pairing(AGGy, g2);
        Element egg_x_vk2 = pairing.pairing(psi,vk2);
        if (egg_AGGy_g_2 .isEqual(egg_x_vk2))
            System.out.println("pairing suc");
        else
            System.out.println("pairing ff～");

        //unblind
        System.out.println("rho" + rho);
        //Element pi = Mangy.duplicate().powZn(rho.negate()).getImmutable();
        Element rho_ni = rho.invert();

        // 计算 (Mangy^rho)^(-1) mod p
        Element pi = AGGy.powZn(rho_ni);
        Element pitest = h1x.duplicate().powZn(sk);
        System.out.println("pi" + pi);
        System.out.println("pitest :" + pitest);
        byte[] real_y = hashToBinary(pi,256);
        byte[] h2pi = hashToBinary(pi, 256);

        Element egg_h1x_vk2 = pairing.pairing(h1x, vk2);
        Element egg_pi_g2 = pairing.pairing(pi,g2);
        if (egg_h1x_vk2 .isEqual(egg_pi_g2))
            System.out.println("suc");
        else
            System.out.println("ff～");

        if (Arrays.equals(real_y, h2pi))
            System.out.println("suc");
        else
            System.out.println("ff～");
    }

    private Element hashToG1(BigInteger input) {
        byte[] inputBytes = input.toByteArray();
        Element element = pairing.getG1().newElement();
        element.setFromHash(inputBytes, 0, inputBytes.length);
        return element.getImmutable();
    }

    private BigInteger hashToZp(Element point) {
        return new BigInteger(point.toBytes()).mod(pairing.getZr().getOrder());
    }

    private byte[] hashToBinary(Element point, int gammaLength) {

        byte[] bytes = point.toBytes();


        byte[] binaryOutput = new byte[gammaLength / 8];
        System.arraycopy(bytes, 0, binaryOutput, 0, Math.min(bytes.length, binaryOutput.length));

        return binaryOutput;
    }

    public static void main(String[] args) {
        long startTime = System.nanoTime();
        PriDVRFMain vrfMain = new PriDVRFMain();
        BigInteger x = GenerateRandomBigInteger(512);
        vrfMain.runVRF(x);
        long endTime = System.nanoTime();
        long duration = endTime - startTime;
        System.out.println("test，time：" + duration + "nanoseconds");
    }
}
