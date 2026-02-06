package org.example;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;


public class priMDVRFNotPairing {
    private final hashToG1 hashToG1;
    private final NIZKWithoutPair nizkProof; // Single zero-knowledge proof object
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
        // Construct NIZK proof object (based on p, g1)
        NIZKWithoutPair nizk = new NIZKWithoutPair(result.p);

        for (int i = 0; i < n; i++) {
           // System.out.println("\n--- Node " + (i + 1) + " ---");

            // Relationship to prove: vk_i = g1^{sk_i}
            var h = result.vk[i];
            var rho = result.skShares[i];

            // Generate proof
            // long startTime1 = System.nanoTime();
            NIZKWithoutPair.Proof proof = nizk.prove(h, rho, result.g1);
           // System.out.println("Proof c = " + proof.c);
           // System.out.println("Proof s = " + proof.s);

            // Verify proof
            boolean ok = nizk.verify(h, proof, result.g1);
           // System.out.println("Verification result: " + ok);
            // long endTime1 = System.nanoTime();
            //long duration1 = endTime1 - startTime1;
            //System.out.println("Test completed, nizk time: " + duration1 + " nanoseconds");
        }
    }

    public priMDVRFNotPairing(BigInteger gx, BigInteger p) {
        this.random = new SecureRandom();
        this.p = p;  // Use the passed prime p
        this.hashToG1 = new hashToG1(p);
        this.g = gx;  // Use the aggregated g^x as generator
        this.nizkProof = new NIZKWithoutPair(p);
        // KeyGen phase: generate private and public keys
        this.sk = new BigInteger(512, random).mod(p.subtract(BigInteger.ONE));  // Private key
    }
    public void runDVRF(BigInteger x) {
        BigInteger h1x = hashToG1.hashToG1(x);
        BigInteger rho = generatePrime(100);
        BigInteger h1xRho = h1x.modPow(rho, p);

        int k = 256;  // Security parameter, fixed to 256
        int n = 100;    // Total number of nodes
        int t = 7;     // Threshold value, generates t-1 degree polynomial
        int[] selectedIndices = {1, 2, 3, 4,5,6,7};  // Selected node indices, can be modified arbitrarily (1<=index<=n), quantity>=t

        // Create DKG instance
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

        // Select first t nodes from selected nodes to recover the secret (t nodes are sufficient to recover)
        BigInteger[] recoveryVK = new BigInteger[t];
        int[] recoveryIndices = new int[t];
        for (int i = 0; i < t; i++) {
            recoveryVK[i] = selectedVK[i];
            recoveryIndices[i] = selectedIndices[i];
        }


        // Recover secret from verification keys
        BigInteger restoredSecret = dkg.restoreSecretFromVK(recoveryVK, recoveryIndices, result.p);
        // Directly recover secret from shares
        //BigInteger directRestoredSK = dkg.restoreSecretDirect(Arrays.copyOfRange(selectedSK, 0, t), recoveryIndices, result.p);
        BigInteger g1_sk = result.g1.modPow(result.originalSk, result.p);
        //BigInteger g1_sk_direct = result.g1.modPow(directRestoredSK, result.p);
        long endTimeDKG = System.nanoTime();
        long durationDKG = endTimeDKG - startTimeDKG;
        System.out.println("Test completed, DKG time: " + durationDKG + "nanoseconds");

//        System.out.println("Original g1^sk: " + g1_sk);
//        System.out.println("Recovered from VK: " + restoredSecret);
//        System.out.println("Directly recovered SK: " + directRestoredSK);
//        System.out.println("Calculated g1^sk from directly recovered SK: " + g1_sk_direct);

        // Compare calculated g1^sk with original using directly recovered SK
        //if (g1_sk_direct.equals(g1_sk)) {
          //  System.out.println("Verification successful");
      //  } else {
//            System.out.println("Verification failed");
//        }
        // Unblind - use DKG's modulus result.p
        BigInteger rho_ni = rho.modInverse(result.p.subtract(BigInteger.ONE));  // Calculate the inverse of rho mod (p-1)
        BigInteger pi = g1_sk.modPow(rho_ni, result.p);
        BigInteger h1xsk = h1x.modPow(sk, result.p);
        //System.out.println("h1xsk: " + h1xsk);
        //System.out.println("pi: " + pi);

        // Verify if h1xsk and pi are equal
         //if (h1xsk.equals(pi)) {
           // System.out.println("h1xsk and pi are equal, verification successful!");
         //} else {
           // System.out.println("h1xsk and pi are not equal, verification failed!");

            // Final verification: use zero-knowledge proof instead of bilinear pairing operation
            // Create new NIZK proof instance using DKG's modulus

      //  }
        NIZKWithoutPair dkgNizkProof = new NIZKWithoutPair(result.p);
        NIZKWithoutPair.Proof Our_Verpi = dkgNizkProof.prove(pi, sk, h1x);

        // Verify zero-knowledge proof
        long startTimeDKGnizk = System.nanoTime();
        if (dkgNizkProof.verify(pi, Our_Verpi, h1x))
            System.out.println("Final VRF unblind verification: Verification successful!");
        else
            System.out.println("Final VRF unblind verification: Verification failed～");
        long endTimeDKGnizk = System.nanoTime();
        long durationDKGnizk = endTimeDKGnizk - startTimeDKGnizk;
        System.out.println("Test completed, nizk time: " + durationDKGnizk + "nanoseconds");
    }


    public static void main(String[] args) {
        // Generate and aggregate g^x using DKG
        long startTime = System.nanoTime();
        
        // DKG parameters
        int k = 256;  // Security parameter
        int n = 100;  // Total number of nodes
        int t = 7;    // Threshold value
        
        // Generate a random x as the original secret
        BigInteger xOriginal = GenerateRandomBigInteger(512);
        
        // Create DKG instance
        DKG dkg = new DKGtest();
        
        // Generate large prime p and generator g
        BigInteger p = generatePrime(512);
        hashToG1 hashToG1 = new hashToG1(p);
        BigInteger g = hashToG1.hashToG1(xOriginal);
        
        // Generate key shares using DKG
        DKG.Result dkgResult = dkg.keygen(k, n, t, p, g, xOriginal);
        
        // Recover g^x from verification keys
        int[] indices = new int[t];
        for (int i = 0; i < t; i++) {
            indices[i] = i + 1;
        }
        BigInteger[] recoveryVK = Arrays.copyOfRange(dkgResult.vk, 0, t);
        BigInteger gx = dkg.restoreSecretFromVK(recoveryVK, indices, p);
        
        // Initialize priMDVRF instance with aggregated g^x
        priMDVRFNotPairing OurScheme_main = new priMDVRFNotPairing(gx, p);
        
        // Run DVRF
        OurScheme_main.runDVRF(xOriginal);
        
        long endTime = System.nanoTime();
        long duration = endTime - startTime;
        System.out.println("Test completed, total time: " + duration + "nanoseconds");
    }
}
