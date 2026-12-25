import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.security.SecureRandom;

/** Shared cryptographic and framing helpers for the TCP demonstration. */
public final class CryptoUtils {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int MAX_FRAME_SIZE = 16 * 1024 * 1024;
    private static final int GCM_NONCE_SIZE = 12;
    private static final int GCM_TAG_SIZE_BITS = 128;

    // RFC 3526, 2048-bit MODP Group (generator 2).
    private static final String GROUP_14_PRIME_HEX =
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC" +
            "2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F8" +
            "3655D23DCA3AD961C62F356208552BB9ED529077096966D6" +
            "70C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE" +
            "39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9D" +
            "E2BCBF6955817183995497CEA956AE515D2261898FA051015" +
            "728E5A8AACAA68FFFFFFFFFFFFFFFF";
    private static final DHParameterSpec DH_PARAMETERS = new DHParameterSpec(
            new java.math.BigInteger(GROUP_14_PRIME_HEX, 16),
            java.math.BigInteger.valueOf(2));

    private CryptoUtils() { }

    public static KeyPair generateDhKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");
        generator.initialize(DH_PARAMETERS, RANDOM);
        return generator.generateKeyPair();
    }

    public static PublicKey decodeDhPublicKey(byte[] encoded) throws GeneralSecurityException {
        if (encoded == null || encoded.length == 0 || encoded.length > MAX_FRAME_SIZE) {
            throw new GeneralSecurityException("Invalid DH public key length");
        }
        return KeyFactory.getInstance("DH").generatePublic(new X509EncodedKeySpec(encoded));
    }

    public static byte[] deriveAesKey(KeyPair ownKeyPair, PublicKey peerPublicKey)
            throws GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("DH");
        agreement.init(ownKeyPair.getPrivate());
        agreement.doPhase(peerPublicKey, true);
        byte[] sharedSecret = agreement.generateSecret();
        return MessageDigest.getInstance("SHA-256").digest(sharedSecret);
    }

    /** Encrypts as nonce || ciphertext || GCM authentication tag. */
    public static byte[] encrypt(byte[] plaintext, byte[] aesKey) throws GeneralSecurityException {
        byte[] nonce = new byte[GCM_NONCE_SIZE];
        RANDOM.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_SIZE_BITS, nonce));
        byte[] ciphertextAndTag = cipher.doFinal(plaintext);
        byte[] result = new byte[nonce.length + ciphertextAndTag.length];
        System.arraycopy(nonce, 0, result, 0, nonce.length);
        System.arraycopy(ciphertextAndTag, 0, result, nonce.length, ciphertextAndTag.length);
        return result;
    }

    public static byte[] decrypt(byte[] message, byte[] aesKey) throws GeneralSecurityException {
        if (message == null || message.length < GCM_NONCE_SIZE + 16) {
            throw new GeneralSecurityException("Encrypted message is too short");
        }
        byte[] nonce = new byte[GCM_NONCE_SIZE];
        System.arraycopy(message, 0, nonce, 0, nonce.length);
        byte[] ciphertextAndTag = new byte[message.length - nonce.length];
        System.arraycopy(message, nonce.length, ciphertextAndTag, 0, ciphertextAndTag.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_SIZE_BITS, nonce));
        return cipher.doFinal(ciphertextAndTag);
    }

    public static void writeFrame(DataOutputStream out, byte[] data) throws IOException {
        if (data == null || data.length > MAX_FRAME_SIZE) {
            throw new IOException("Frame is too large");
        }
        out.writeInt(data.length);
        out.write(data);
        out.flush();
    }

    /** Returns null only when the peer cleanly closes before another frame. */
    public static byte[] readFrame(DataInputStream in) throws IOException {
        final int length;
        try {
            length = in.readInt();
        } catch (EOFException e) {
            return null;
        }
        if (length < 0 || length > MAX_FRAME_SIZE) {
            throw new IOException("Invalid frame length: " + length);
        }
        byte[] data = new byte[length];
        in.readFully(data);
        return data;
    }
}
