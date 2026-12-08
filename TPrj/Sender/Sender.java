/* Jorge Medrano | CS 3750 Term Project | Option 1 */
import java.io.*;
import javax.crypto.Cipher;

public class Sender {
    public static void main(String[] args) throws Exception {
        BufferedReader console = new BufferedReader(new InputStreamReader(System.in));
        System.out.println("Input the name of the message file:");
        String file = console.readLine();
        FilesCrypto.checkName(file,"message.dd","message.add-msg","message.rsacipher","symmetric.key","YPublic.key");
        byte[] digest = FilesCrypto.hash(file);
        System.out.println("Do you want to invert the 1st byte in SHA256(M)? (Y or N)");
        String choice = console.readLine();
        if ("Y".equalsIgnoreCase(choice)) digest[0] = (byte)~digest[0];
        else if (!"N".equalsIgnoreCase(choice)) throw new IOException("Expected Y or N.");
        FilesCrypto.save("message.dd", digest);
        FilesCrypto.display("Sender digest (message.dd)",digest);
        byte[] prefix = FilesCrypto.aes(digest,Cipher.ENCRYPT_MODE);
        FilesCrypto.display("AES-encrypted digest (first 32 bytes of message.add-msg)",prefix);
        try (OutputStream out = FilesCrypto.output("message.add-msg"); InputStream in = FilesCrypto.input(file)) {
            out.write(prefix);
            FilesCrypto.copy(in,out);
        }
        FilesCrypto.rsa("message.add-msg","message.rsacipher",true);
        System.out.println("Saved message.rsacipher (" + new File("message.rsacipher").length() + " bytes).");
    }
}
