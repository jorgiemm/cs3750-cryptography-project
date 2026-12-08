/* Jorge Medrano | CS 3750 Term Project | Option 1 */
import java.io.*;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class Receiver {
    public static void main(String[] args) throws Exception {
        BufferedReader console = new BufferedReader(new InputStreamReader(System.in));
        System.out.println("Input the name of the message file:");
        String file = console.readLine();
        FilesCrypto.checkName(file,"message.dd","message.add-msg","message.rsacipher","symmetric.key","YPrivate.key");
        FilesCrypto.rsa("message.rsacipher","message.add-msg",false);
        byte[] prefix = new byte[32];
        try (DataInputStream in = new DataInputStream(FilesCrypto.input("message.add-msg"))) {
            in.readFully(prefix);
            try (OutputStream out = FilesCrypto.output(file)) { FilesCrypto.copy(in,out); }
        }
        byte[] expected = FilesCrypto.aes(prefix,Cipher.DECRYPT_MODE);
        FilesCrypto.save("message.dd",expected);
        FilesCrypto.display("Received digest (message.dd)",expected);
        byte[] actual = FilesCrypto.hash(file);
        FilesCrypto.display("Locally calculated SHA256(M)",actual);
        System.out.println("Recovered " + new File(file).length() + " bytes in " + file);
        if (!MessageDigest.isEqual(expected,actual)) {
            System.out.println("Authentication FAIL: hashing error.");
            System.exit(1);
        }
        System.out.println("Authentication PASS.");
    }
}
