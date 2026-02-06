package org.example;

import it.unisa.dia.gas.jpbc.*;
import java.security.SecureRandom;
import org.bouncycastle.crypto.digests.SHA256Digest;


public class NIZKProofDvrf {
    private final Pairing pairing;  // 配对对象
    private final SecureRandom random;  // 随机数生成器
    private final Element g;  // 群生成元（可以是 G1 或 G2）
    private final Field Zr;  // Zr 群（标量群）

    // 构造函数，初始化必要的对象
    public NIZKProofDvrf(Pairing pairing, Element g) {
        this.pairing = pairing;
        this.random = new SecureRandom();
        this.g = g;
        this.Zr = pairing.getZr();  // 获取 Zr 群
    }

    public Proof EqProve(Element psi, Element g1,Element Mangw, Element vki,Element ski) {
        // 生成随机数 r，属于 Zr 群
        Element r = Zr.newRandomElement();  // r 是 Zr 群中的元素

        // 计算 alpha  beta
        Element alpha = psi.duplicate().powZn(r).getImmutable();  // g^r 计算得到 alpha
        Element beta = g1.duplicate().powZn(r).getImmutable(); //同上
        //System.out.println("beta:" + beta);
        // 计算 c = H
        Element c = this.hash(psi, g1, Mangw,vki, alpha,beta);  // 调用 hash 函数，返回 Zr 群中的元素
        // 计算 s = r + rho * c（mod p-1），rho 和 c 都是 Zr 群中的元素
        Element s = r.duplicate().add(ski.duplicate().mul(c));  // s = r + rho * c
        //System.out.println("c: " + c + ", s: " + s);
        // 返回零知识证明
        return new Proof(c, s);
    }


    public boolean EqVer(Element psi, Element g1, Element Mangw, Element vki, Proof proof) {
        // 获取零知识证明中的 c 和 s
        Element c = proof.getC();  // 不用 .duplicate()，只是确保计算时不修改它
        //System.out.println("getc1:" + c);

        Element s = proof.getS();

        // 深拷贝确保原始对象不受影响
        Element cCopy = deepCopy(c);
        Element sCopy = deepCopy(s);

        // 计算 alpha = g^s * h^(-c)
        Element cNegated = cCopy.negate();  // 计算 c 的负值

        Element alpha = psi.powZn(sCopy).mul(Mangw.powZn(cNegated));  // g^s * h^(-c)
        Element beta = g1.powZn(sCopy).mul(vki.powZn(cNegated));
        // 验证 c 是否等于 h

        //System.out.println("beta:" + beta);
        Element cCalculated = this.hash(psi, g1, Mangw,vki, alpha,beta);  // 计算 hash(g, h, alpha)
        //System.out.println("getc4:" + cCopy);  // 输出副本，确保不变

        // 通过字符串表示进行比较
        //String cStr = c.toString();
        //String cCalculatedStr = cCalculated.toString();

        //System.out.println("c: " + cStr + ", cCalculated: " + cCalculatedStr);

        // 直接比较字符串是否相等
        return c.isEqual(cCalculated);  // 比较字符串表示是否相同
    }

    // 深度克隆方法
    private Element deepCopy(Element original) {
        // 创建一个新的 Element 实例，确保深拷贝
        return original.getImmutable().duplicate();  // 如果 JPBC 不支持深度克隆，使用这些方法
    }








    private Element hash(Element psi, Element g1, Element Mangw, Element vki, Element alpha, Element beta) {
        SHA256Digest digest = new SHA256Digest();

        // 将所有输入参数的字节拼接
        byte[] input = concatenate(psi.toBytes(), g1.toBytes());
        input = concatenate(input, Mangw.toBytes());
        input = concatenate(input, vki.toBytes());
        input = concatenate(input, alpha.toBytes());
        input = concatenate(input, beta.toBytes());

        // 更新哈希函数
        digest.update(input, 0, input.length);
        byte[] hash = new byte[digest.getDigestSize()];
        digest.doFinal(hash, 0);

        // 将哈希值转换为 Zr 群中的元素
        return this.pairing.getZr().newElementFromBytes(hash);
    }

    // 辅助方法：拼接字节数组
    private byte[] concatenate(byte[]... arrays) {
        int totalLength = 0;
        for (byte[] array : arrays) {
            totalLength += array.length;
        }

        byte[] result = new byte[totalLength];
        int currentIndex = 0;

        for (byte[] array : arrays) {
            System.arraycopy(array, 0, result, currentIndex, array.length);
            currentIndex += array.length;
        }

        return result;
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

        // 构造函数，接受 Element 类型的 c 和 s
        public Proof(Element c, Element s) {
            this.c = c;
            this.s = s;
        }

        // 获取 c 的值
        public Element getC() {
            return this.c;
        }

        // 获取 s 的值
        public Element getS() {
            return this.s;
        }
    }


}

