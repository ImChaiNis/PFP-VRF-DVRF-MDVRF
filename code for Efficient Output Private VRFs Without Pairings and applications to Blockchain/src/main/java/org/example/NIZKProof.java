package org.example;

import it.unisa.dia.gas.jpbc.*;
import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.crypto.digests.SHA256Digest;


public class NIZKProof {
    private final Pairing pairing;  // 配对对象
    private final SecureRandom random;  // 随机数生成器
    private final Element g;  // 群生成元（可以是 G1 或 G2）
    private final Field Zr;  // Zr 群（标量群）


    public NIZKProof(Pairing pairing, Element g) {
        this.pairing = pairing;
        this.random = new SecureRandom();
        this.g = g;
        this.Zr = pairing.getZr();  // 获取 Zr 群
    }

    public Proof KExpProve(Element h1x, Element psi, Element rho) {
        // 生成随机数 r，属于 Zr 群
        Element r = Zr.newRandomElement();  // r 是 Zr 群中的元素
        System.out.println("Prove: r = " + r);

        // 计算 alpha = h1x^r
        Element alpha = h1x.powZn(r);
        System.out.println("Prove: alpha = " + alpha);
        
        // 计算 c = H(h1x, psi, alpha)
        Element c = this.hash(h1x, psi, alpha);
        System.out.println("Prove: c = " + c);

        // 计算 s = r + rho * c (mod Zr_order)
        Element rhoMulC = rho.mul(c);
        Element s = r.add(rhoMulC);  // s = r + rho*c，在Zr群中自动处理模运算
        System.out.println("Prove: s = " + s);

        return new Proof(c.getImmutable(), s.getImmutable());
    }


    public boolean KExpVer(Element h1x, Element psi, Proof proof) {
        // 获取证明中的 c 和 s
        Element c = proof.getC();
        Element s = proof.getS();
        System.out.println("Verify: c = " + c);
        System.out.println("Verify: s = " + s);

        // 计算 alpha' = h1x^s * psi^(-c)
        // 计算 h1x^s
        Element h1xPowS = h1x.duplicate().powZn(s);
        System.out.println("Verify: h1x^s = " + h1xPowS);
        
        // 计算 psi^c，然后求逆得到 psi^(-c)
        Element psiPowC = psi.duplicate().powZn(c);
        System.out.println("Verify: psi^c = " + psiPowC);
        Element psiPowCNeg = psiPowC.duplicate().invert();
        System.out.println("Verify: psi^(-c) = " + psiPowCNeg);
        
        // 计算 alpha' = h1x^s * psi^(-c)
        Element alphaPrime = h1xPowS.duplicate().mul(psiPowCNeg);
        System.out.println("Verify: alpha' = " + alphaPrime);

        // 计算 c' = H(h1x, psi, alpha')
        Element cPrime = this.hash(h1x, psi, alphaPrime);
        System.out.println("Verify: c' = " + cPrime);

        // 验证 c 是否等于 c'
        boolean result = c.isEqual(cPrime);
        System.out.println("Verify: c == c' ? " + result);
        return result;
    }

    private Element deepCopy(Element original) {

        return original.getImmutable().duplicate();
    }








    private Element hash(Element h1x, Element psi, Element alpha) {
        // 使用JPBC库的内置哈希功能，将元素映射到Zr群
        // 这是一个更可靠的实现方式
        Element hash = pairing.getZr().newElement();
        
        // 使用元素的字节表示来构建哈希输入
        byte[] h1xBytes = h1x.toBytes();
        byte[] psiBytes = psi.toBytes();
        byte[] alphaBytes = alpha.toBytes();
        
        // 连接所有字节
        byte[] combined = new byte[h1xBytes.length + psiBytes.length + alphaBytes.length];
        System.arraycopy(h1xBytes, 0, combined, 0, h1xBytes.length);
        System.arraycopy(psiBytes, 0, combined, h1xBytes.length, psiBytes.length);
        System.arraycopy(alphaBytes, 0, combined, h1xBytes.length + psiBytes.length, alphaBytes.length);
        
        // 使用setFromHash方法将字节数组转换为Zr群元素
        hash.setFromHash(combined, 0, combined.length);
        
        return hash;
    }

    private byte[] concatenate(byte[] first, byte[] second) {
        byte[] result = new byte[first.length + second.length];
        System.arraycopy(first, 0, result, 0, first.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }




    public static class Proof {
        private final Element c;  // c 是 Zr 群中的元素
        private final Element s;  // s 依然是 Element 类型，可以是 Zr 或 G1/G2 中的元素

        public Proof(Element c, Element s) {
            this.c = c.getImmutable();
            this.s = s.getImmutable();
        }

        public Element getC() {
            return this.c;
        }

        public Element getS() {
            return this.s;
        }
    }


}
