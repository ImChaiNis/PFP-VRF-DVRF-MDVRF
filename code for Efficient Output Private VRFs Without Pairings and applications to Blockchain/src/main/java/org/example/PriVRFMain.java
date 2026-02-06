package org.example;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

public class PriVRFMain {
    private final Pairing pairing;
    private final SecureRandom random;
    private final Element g1, g2;
    private final Element sk, vk1, vk2;
    private final NIZKProof nizkProof;
    private final Element g;

    public PriVRFMain() {
        this.pairing = PairingFactory.getPairing("bn256.properties");
        this.random = new SecureRandom();

        this.g1 = pairing.getG1().newRandomElement().getImmutable();
        this.g2 = pairing.getG2().newRandomElement().getImmutable();

        this.sk = getRandomInvertibleElement(pairing.getZr());
        this.vk1 = g1.powZn(sk).getImmutable();
        this.vk2 = g2.powZn(sk).getImmutable();
        this.g = pairing.getG1().newRandomElement().getImmutable();
        this.nizkProof = new NIZKProof(pairing, g);
    }

    public void runVRF(BigInteger x) {
        Element h1x = hashToG1(x);
        System.out.println(" h1x: " + h1x);

        Element rho = getRandomInvertibleElement(pairing.getZr());
        Element psi = h1x.powZn(rho).getImmutable();
        System.out.println(" rho: " + rho);
        System.out.println(" psi: " + psi);

        NIZKProof.Proof mu = nizkProof.KExpProve(h1x, psi, rho);

        if (nizkProof.KExpVer(h1x, psi, mu)) {
            System.out.println("nizk suc！");
        } else {
            System.out.println("nizk ff～");
        }

        Element Mangy = psi.powZn(sk);

        Element egg_many_g_2 = pairing.pairing(Mangy, g2);
        Element egg_x_vk2 = pairing.pairing(psi, vk2);
        if (egg_many_g_2.isEqual(egg_x_vk2)) {
            System.out.println("pairing suc");
        } else {
            System.out.println("pairing ff～");
        }

        Element rhoInv = rho.invert();
        Element pi = Mangy.powZn(rhoInv);
        Element pitest = h1x.duplicate().powZn(sk);
        System.out.println("pi: " + pi);
        System.out.println("pitest: " + pitest);

        Element egg_h1x_vk2 = pairing.pairing(h1x, vk2);
        Element egg_pi_g2 = pairing.pairing(pi, g2);
        if (egg_h1x_vk2.isEqual(egg_pi_g2)) {
            System.out.println("suc");
        } else {
            System.out.println("ff～");
        }
    }

    private Element hashToG1(BigInteger input) {
        byte[] inputBytes = input.toByteArray();
        Element element = pairing.getG1().newElement();
        element.setFromHash(inputBytes, 0, inputBytes.length);
        return element.getImmutable();
    }

    private Element getRandomInvertibleElement(Field zr) {
        Element element;
        BigInteger order = zr.getOrder();
        do {
            element = zr.newRandomElement();
        } while (!element.toBigInteger().gcd(order).equals(BigInteger.ONE));
        return element;
    }
    public static BigInteger generateRandomBigInteger(int bitLength) {
        SecureRandom random = new SecureRandom();

        return new BigInteger(bitLength, random);
    }

    public static void main(String[] args) {
        long startTime = System.nanoTime();
        PriVRFMain vrfMain = new PriVRFMain();
        BigInteger x = generateRandomBigInteger(512);
        //BigInteger x = new BigInteger("123456789012345678954857542544542");
        vrfMain.runVRF(x);
        long endTime = System.nanoTime();
        long duration = endTime - startTime;
        System.out.println("tesd success：" + duration + "nanoseconds");
    }
}
