import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;

public class TCPClient {
    private static final int DEFAULT_PORT = 1234;

    public static void main(String[] args) {
        String host = args.length > 0 ? args[0] : "localhost";
        int port = args.length > 1 ? Integer.parseInt(args[1]) : DEFAULT_PORT;
        try {
            run(host, port);
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("Client stopped: " + e.getMessage());
        }
    }

    private static void run(String host, int port) throws IOException, GeneralSecurityException {
        try (Socket socket = new Socket(host, port);
             DataInputStream in = new DataInputStream(socket.getInputStream());
             DataOutputStream out = new DataOutputStream(socket.getOutputStream());
             BufferedReader userInput = new BufferedReader(new InputStreamReader(System.in))) {

            KeyPair clientKeys = CryptoUtils.generateDhKeyPair();
            CryptoUtils.writeFrame(out, clientKeys.getPublic().getEncoded());
            byte[] serverPublicBytes = CryptoUtils.readFrame(in);
            if (serverPublicBytes == null) {
                throw new IOException("Server disconnected during DH handshake");
            }
            byte[] aesKey = CryptoUtils.deriveAesKey(clientKeys,
                    CryptoUtils.decodeDhPublicKey(serverPublicBytes));
            System.out.println("Connected. Diffie-Hellman handshake complete.");

            while (true) {
                System.out.print("Enter message: ");
                String message = userInput.readLine();
                if (message == null) {
                    message = "close";
                }
                // Demonstration logging only: never log AES keys or private DH values.
                System.out.println("[CLIENT] Original message: " + message);
                byte[] encryptedMessage = CryptoUtils.encrypt(
                        message.getBytes(StandardCharsets.UTF_8), aesKey);
                System.out.println("[CLIENT] Encrypted message (Base64): "
                        + java.util.Base64.getEncoder().encodeToString(encryptedMessage));
                System.out.println("[CLIENT] Sending encrypted message to server...");
                // The network still receives the original binary length-prefixed frame,
                // not the Base64 display string.
                CryptoUtils.writeFrame(out, encryptedMessage);
                if (message.equals("close")) {
                    break;
                }

                byte[] encryptedResponse = CryptoUtils.readFrame(in);
                if (encryptedResponse == null) {
                    throw new IOException("Server disconnected");
                }
                try {
                    System.out.println("[CLIENT] Received encrypted response.");
                    String response = new String(CryptoUtils.decrypt(encryptedResponse, aesKey),
                            StandardCharsets.UTF_8);
                    System.out.println("[CLIENT] Decrypted server response: " + response);
                } catch (GeneralSecurityException e) {
                    System.err.println("Rejected server message: authentication failed.");
                    break;
                }
            }
        }
    }
}
