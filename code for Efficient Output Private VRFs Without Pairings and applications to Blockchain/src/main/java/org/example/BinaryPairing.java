import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

public class BinaryPairing {
    public static void main(String[] args) {
        Pairing bp = PairingFactory.getPairing("bn256.properties");


        Field Zr = bp.getZr();
        Field G1 = bp.getG1();
        Field G2 = bp.getG2();

        Element g1 = G1.newRandomElement();
        Element g2 = G2.newRandomElement();

        Element a = Zr.newRandomElement();
        Element b = Zr.newRandomElement();

        Element g_a = g1.duplicate().powZn(a);
        System.out.println("g_a" + g_a);
        Element g_b = g2.duplicate().powZn(b);
        System.out.println("g_b" + g_b);
        Element egg_ab = bp.pairing(g_a, g_b);

        Element egg = bp.pairing(g1, g2);
        Element ab = a.duplicate().mul(b);
        Element egg_ab_p = egg. duplicate().powZn(ab);


        if (egg_ab .isEqual(egg_ab_p))
            System.out.println("Yes");
        else
            System.out.println("No");

    }
}


