package com.keyjolt.service;

import com.keyjolt.model.KeyRequest;
import com.keyjolt.util.FileUtils;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.Features;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.openpgp.*;
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptor;
import org.bouncycastle.openpgp.operator.PGPDigestCalculator;
import org.bouncycastle.openpgp.operator.bc.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import org.bouncycastle.util.encoders.Hex;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Date;
import java.util.concurrent.CompletableFuture;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Service for generating PGP key pairs using Bouncy Castle
 */
@Service
public class PgpKeyService {

    private static final Logger logger = LoggerFactory.getLogger(PgpKeyService.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    
    @Autowired
    private FileUtils fileUtils;
    
    private static final int[] PREFERRED_HASH_ALGORITHMS = {
        HashAlgorithmTags.SHA256,
        HashAlgorithmTags.SHA384,
        HashAlgorithmTags.SHA512
    };

    private static final int[] PREFERRED_SYMMETRIC_ALGORITHMS = {
        SymmetricKeyAlgorithmTags.AES_256,
        SymmetricKeyAlgorithmTags.AES_192,
        SymmetricKeyAlgorithmTags.AES_128
    };

    /**
     * S2K work factor for passphrase-protected secret keys, as the raw encoded
     * octet: 0xC0 decodes to ~4.2M octets hashed per passphrase guess (roughly
     * GnuPG-class offline cost). The BouncyCastle default 0x60 = 65,536 made
     * exported secret keys far cheaper to crack offline.
     */
    private static final int PGP_SECRET_S2K_COUNT = 0xC0;

    
    /**
     * Generate a PGP key pair based on the request parameters
     */
    public PgpKeyPair generateKeyPair(KeyRequest request, String requestDir) throws Exception {
        // The master key and the encryption subkey are independent RSA keys and
        // prime search dominates the request time, so generate them in parallel.
        int bits = request.getEncryptionStrength();
        CompletableFuture<AsymmetricCipherKeyPair> subKeyFuture =
            CompletableFuture.supplyAsync(() -> newRsaKeyPair(bits));
        AsymmetricCipherKeyPair keyPair = newRsaKeyPair(bits);
        
        // Create PGP key pair
        Date now = new Date();
        Date expiry = null;
        if (request.getKeyExpiry() > 0) {
            expiry = new Date(now.getTime() + (request.getKeyExpiry() * 24L * 60L * 60L * 1000L));
        }
        
        PGPDigestCalculator sha1Calc = new BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1);
        PGPKeyPair pgpKeyPair = new BcPGPKeyPair(PGPPublicKey.RSA_GENERAL, keyPair, now);
        
        // Create user ID
        String userId = String.format("%s <%s>", request.getName(), request.getEmail());
        
        // Create signature subpacket generator for master key
        PGPSignatureSubpacketGenerator masterSubpktGen = new PGPSignatureSubpacketGenerator();
        masterSubpktGen.setKeyFlags(false, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA);
        masterSubpktGen.setPreferredHashAlgorithms(false, PREFERRED_HASH_ALGORITHMS);
        masterSubpktGen.setPreferredSymmetricAlgorithms(false, PREFERRED_SYMMETRIC_ALGORITHMS);
        masterSubpktGen.setFeature(false, Features.FEATURE_MODIFICATION_DETECTION);
        
        if (expiry != null) {
            masterSubpktGen.setKeyExpirationTime(false, (expiry.getTime() - now.getTime()) / 1000);
        }
        
        // Create key ring generator
        PBESecretKeyEncryptor secretKeyEncryptor = null;
        if (request.getPassword() != null && !request.getPassword().isEmpty()) {
            BcPBESecretKeyEncryptorBuilder encryptorBuilder = new BcPBESecretKeyEncryptorBuilder(
                PGPEncryptedData.AES_256,
                new BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA256),
                PGP_SECRET_S2K_COUNT
            );
            secretKeyEncryptor = encryptorBuilder.build(request.getPassword().toCharArray());
        }

        PGPKeyRingGenerator keyRingGen = new PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION,
            pgpKeyPair,
            userId,
            sha1Calc,
            masterSubpktGen.generate(),
            null,
            new BcPGPContentSignerBuilder(pgpKeyPair.getPublicKey().getAlgorithm(), HashAlgorithmTags.SHA256),
            secretKeyEncryptor // Pass the encryptor
        );
        
        // Generate encryption subkey
        PGPKeyPair encKeyPair = new BcPGPKeyPair(PGPPublicKey.RSA_GENERAL, subKeyFuture.join(), now);
        PGPSignatureSubpacketGenerator encSubpktGen = new PGPSignatureSubpacketGenerator();
        encSubpktGen.setKeyFlags(false, KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE);
        
        if (expiry != null) {
            encSubpktGen.setKeyExpirationTime(false, (expiry.getTime() - now.getTime()) / 1000);
        }
        
        keyRingGen.addSubKey(encKeyPair, encSubpktGen.generate(), null);
        
        // Generate key rings
        PGPPublicKeyRing publicKeyRing = keyRingGen.generatePublicKeyRing();
        PGPSecretKeyRing secretKeyRing = keyRingGen.generateSecretKeyRing();
        
        // Key ID and full v4 fingerprint (160-bit, the value GnuPG shows and the
        // one users should verify after import).
        String keyId = Long.toHexString(publicKeyRing.getPublicKey().getKeyID()).toUpperCase();
        String fingerprint = Hex.toHexString(publicKeyRing.getPublicKey().getFingerprint()).toUpperCase();
        
        String publicKeyArmored = new String(exportArmored(publicKeyRing), StandardCharsets.UTF_8);
        
        // Opaque file names (KEYLIFE-004): the download URL must not carry the
        // user's email or name into proxy/CDN access logs. The 128-bit request
        // token in the URL path already makes every file name unique, and the
        // armored key itself carries the user ID.
        String publicKeyFilename = "pgp_public.asc";
        String privateKeyFilename = "pgp_private.asc";
        
        // Write files
        File publicKeyFile = fileUtils.writeToTempFile(requestDir, publicKeyFilename,
            publicKeyArmored.getBytes(StandardCharsets.UTF_8), false);
        // KEYLIFE-002: the armored secret key ring only ever exists as bytes,
        // which are zeroed once written, like SshKeyService does. No String copy.
        byte[] privateKeyBytes = exportArmored(secretKeyRing);
        File privateKeyFile;
        try {
            privateKeyFile = fileUtils.writeToTempFile(requestDir, privateKeyFilename, privateKeyBytes, true);
        } finally {
            Arrays.fill(privateKeyBytes, (byte) 0);
        }
        
        return new PgpKeyPair(keyId, fingerprint, publicKeyFile, privateKeyFile, publicKeyArmored);
    }
    
    private static AsymmetricCipherKeyPair newRsaKeyPair(int bits) {
        RSAKeyPairGenerator generator = new RSAKeyPairGenerator();
        generator.init(new RSAKeyGenerationParameters(
            BigInteger.valueOf(65537), SECURE_RANDOM, bits, 80));
        return generator.generateKeyPair();
    }

    /**
     * Armors a key ring into a fresh byte array. The stream's internal buffer
     * is zeroed before returning, so the only copy left is the returned array,
     * which the caller zeroes after use when it holds secret key material.
     * The buffer starts large enough for an RSA-4096 secret ring, so it does
     * not grow (growth would leave unzeroed copies behind).
     */
    private byte[] exportArmored(PGPKeyRing keyRing) throws IOException {
        WipeableByteArrayOutputStream out = new WipeableByteArrayOutputStream(EXPORT_BUFFER_BYTES);
        try {
            try (ArmoredOutputStream armoredOut = new ArmoredOutputStream(out)) {
                armoredOut.setHeader("Comment", "Key created by KeyJolt \u2013 https://keyjolt.dev");
                keyRing.encode(armoredOut);
            }
            return out.toByteArray();
        } finally {
            out.wipe();
        }
    }

    /** Initial export buffer; an armored RSA-4096 secret ring with subkey is about 7 KiB. */
    private static final int EXPORT_BUFFER_BYTES = 16 * 1024;

    /** ByteArrayOutputStream whose internal buffer can be zeroed. */
    private static final class WipeableByteArrayOutputStream extends ByteArrayOutputStream {
        WipeableByteArrayOutputStream(int size) {
            super(size);
        }

        synchronized void wipe() {
            Arrays.fill(buf, (byte) 0);
            count = 0;
        }
    }
    
    /**
     * Inner class to hold PGP key pair information
     */
    public static class PgpKeyPair {
        private final String keyId;
        private final String fingerprint;
        private final File publicKeyFile;
        private final File privateKeyFile;
        private final String publicKeyContent;
        
        /** Holds no private key material: the secret ring lives only in privateKeyFile. */
        public PgpKeyPair(String keyId, String fingerprint, File publicKeyFile, File privateKeyFile,
                         String publicKeyContent) {
            this.keyId = keyId;
            this.fingerprint = fingerprint;
            this.publicKeyFile = publicKeyFile;
            this.privateKeyFile = privateKeyFile;
            this.publicKeyContent = publicKeyContent;
        }
        
        // Getters
        public String getKeyId() { return keyId; }
        public String getFingerprint() { return fingerprint; }
        public File getPublicKeyFile() { return publicKeyFile; }
        public File getPrivateKeyFile() { return privateKeyFile; }
        public String getPublicKeyContent() { return publicKeyContent; }
    }
}
