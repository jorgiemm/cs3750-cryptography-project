# CS3750 Cryptography Project

Jorge Medrano · Computer and Network Security

A Java course demonstration of encrypted file transfer and digest verification. KeyGen creates the RSA key pairs and saves a user-supplied AES key. Sender hashes an input file with SHA-256, encrypts the digest with AES, and encrypts the combined digest and message for the receiver using RSA. Receiver recovers the message, hashes it independently, and compares the digests.

## Run the demo

Use a JDK with javac and a Bash terminal. From the repository root:

```bash
cd TPrj
(cd KeyGen && javac KeyGen.java && java KeyGen)
```

At the prompt, enter a fresh demo key of exactly 16 ASCII characters. Then run:

```bash
cp KeyGen/{symmetric.key,YPublic.key} Sender/
cp KeyGen/{symmetric.key,YPrivate.key} Receiver/
printf 'Friday demo\n' > Sender/message.txt
(cd Sender && javac FilesCrypto.java Sender.java && java Sender)
```

Enter `message.txt` and choose `N` for the normal run. Transfer the resulting ciphertext and run the receiver:

```bash
cp Sender/message.rsacipher Receiver/
(cd Receiver && javac FilesCrypto.java Receiver.java && java Receiver)
```

Enter `recovered.txt` as the **output filename**. Expect `Authentication PASS.` and matching file contents. Compare them with `cmp Sender/message.txt Receiver/recovered.txt`.

For the failure demonstration, run Sender again with the same input, choose `Y`, copy the new ciphertext, and rerun Receiver. The message bytes are preserved, but the altered digest triggers `Authentication FAIL: hashing error.`

The algorithms, modes and file formats follow the class exercise. Use fresh demonstration keys for each setup.
