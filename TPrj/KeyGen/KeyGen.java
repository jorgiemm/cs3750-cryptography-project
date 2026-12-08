/* Jorge Medrano | CS 3750 Term Project | Option 1 */
import java.io.*;
import java.security.*;
import java.security.interfaces.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

public class KeyGen {
    static void save(String file, BigInteger modulus, BigInteger exponent) throws IOException {
        try (ObjectOutputStream out = new ObjectOutputStream(new FileOutputStream(file))) {
            out.writeObject(modulus);
            out.writeObject(exponent);
        }
    }

    public static void main(String[] args) throws Exception {
        BufferedReader console = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        System.out.println("Enter a 16-character AES key (16 UTF-8 bytes):");
        String key = console.readLine();
        if (key == null || key.length() != 16 || key.getBytes(StandardCharsets.UTF_8).length != 16)
            throw new IllegalArgumentException("Expected 16 characters totaling 16 UTF-8 bytes.");
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        for (String name : new String[]{"X","Y"}) {
            KeyPair pair = generator.generateKeyPair();
            RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
            RSAPrivateKey priv = (RSAPrivateKey) pair.getPrivate();
            save(name+"Public.key", pub.getModulus(), pub.getPublicExponent());
            save(name+"Private.key", priv.getModulus(), priv.getPrivateExponent());
            System.out.println("Saved " + name + "Public.key and " + name + "Private.key");
        }
        try (Writer out = new OutputStreamWriter(new FileOutputStream("symmetric.key"), StandardCharsets.UTF_8)) {
            out.write(key);
        }
        System.out.println("Saved symmetric.key (16 UTF-8 bytes).");
    }
}
