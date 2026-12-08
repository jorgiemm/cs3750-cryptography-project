/* Jorge Medrano | CS 3750 Term Project | Option 1 */
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;

final class FilesCrypto {
    static BufferedInputStream input(String file) throws IOException {
        return new BufferedInputStream(new FileInputStream(file));
    }
    static BufferedOutputStream output(String file) throws IOException {
        return new BufferedOutputStream(new FileOutputStream(file));
    }
    static byte[] hash(String file) throws Exception {
        MessageDigest hash = MessageDigest.getInstance("SHA-256");
        try (InputStream in = input(file)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) hash.update(buf, 0, n);
        }
        return hash.digest();
    }
    static void display(String label, byte[] data) {
        System.out.println(label);
        for (byte b : data) System.out.printf("%02X ", b & 255);
        System.out.println();
    }
    static byte[] aes(byte[] digest, int mode) throws Exception {
        byte[] key = Files.readAllBytes(Paths.get("symmetric.key"));
        if (key.length != 16) throw new IOException("Expected 16-byte shared key.");
        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(mode, new SecretKeySpec(key,"AES"));
        return aes.doFinal(digest);
    }
    static void save(String file, byte[] bytes) throws IOException {
        try (OutputStream out = output(file)) { out.write(bytes); }
    }
    static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
    }
    static void rsa(String source, String target, boolean encrypt) throws Exception {
        String keyFile = encrypt ? "YPublic.key" : "YPrivate.key";
        BigInteger modulus, exponent;
        try (ObjectInputStream keys = new ObjectInputStream(input(keyFile))) {
            modulus = (BigInteger)keys.readObject();
            exponent = (BigInteger)keys.readObject();
        }
        KeyFactory factory = KeyFactory.getInstance("RSA");
        Key key = encrypt ? factory.generatePublic(new RSAPublicKeySpec(modulus,exponent))
                          : factory.generatePrivate(new RSAPrivateKeySpec(modulus,exponent));
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsa.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, key);
        int width = (modulus.bitLength()+7)/8;
        byte[] chunk = new byte[encrypt ? width-11 : width];
        try (DataInputStream in = new DataInputStream(input(source)); OutputStream out = output(target)) {
            while (true) {
                int count = 0, n;
                while (count < chunk.length && (n = in.read(chunk,count,chunk.length-count)) != -1) count += n;
                if (count == 0) break;
                if (!encrypt && count != width) throw new EOFException("Incomplete RSA block.");
                out.write(rsa.doFinal(chunk,0,count));
            }
        }
    }
    static void checkName(String file, String... reserved) throws IOException {
        File path = new File(file).getCanonicalFile();
        for (String name : reserved) {
            File other = new File(name).getCanonicalFile();
            if (path.equals(other) || (path.exists() && other.exists() && Files.isSameFile(path.toPath(),other.toPath())))
                throw new IOException("Choose a message filename distinct from " + name);
        }
    }
}
