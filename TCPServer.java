import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;

public class TCPServer {
    private static final int DEFAULT_PORT = 1234;

    public static void main(String[] args) {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        System.out.println("Listening on port " + port + "...");
        try (ServerSocket serverSocket = new ServerSocket(port)) {
            while (true) {
                try (Socket client = serverSocket.accept()) {
                    System.out.println("Client connected: " + client.getInetAddress());
                    handleClient(client);
                } catch (IOException | GeneralSecurityException e) {
                    System.err.println("Client session ended: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            System.err.println("Unable to listen on port " + port + ": " + e.getMessage());
        }
    }

    private static void handleClient(Socket client) throws IOException, GeneralSecurityException {
        try (DataInputStream in = new DataInputStream(client.getInputStream());
             DataOutputStream out = new DataOutputStream(client.getOutputStream())) {

            byte[] clientPublicBytes = CryptoUtils.readFrame(in);
            if (clientPublicBytes == null) {
                return;
            }
            KeyPair serverKeys = CryptoUtils.generateDhKeyPair();
            CryptoUtils.writeFrame(out, serverKeys.getPublic().getEncoded());
            byte[] aesKey = CryptoUtils.deriveAesKey(serverKeys,
                    CryptoUtils.decodeDhPublicKey(clientPublicBytes));
            System.out.println("Diffie-Hellman handshake complete.");

            int numMessages = 0;
            while (true) {
                byte[] encryptedMessage = CryptoUtils.readFrame(in);
                if (encryptedMessage == null) {
                    return;
                }
                final String message;
                try {
                    // Demonstration logging only: never log AES keys or private DH values.
                    System.out.println("[SERVER] Received encrypted message from client.");
                    message = new String(CryptoUtils.decrypt(encryptedMessage, aesKey),
                            StandardCharsets.UTF_8);
                    System.out.println("[SERVER] Decrypted client message: " + message);
                } catch (GeneralSecurityException e) {
                    System.err.println("Rejected client message: authentication failed.");
                    return;
                }
                if (message.equals("close")) {
                    return;
                }

                numMessages++;
                String response = "Message" + numMessages + ":" + message;
                System.out.println("[SERVER] Original response: " + response);
                byte[] encryptedResponse = CryptoUtils.encrypt(
                        response.getBytes(StandardCharsets.UTF_8), aesKey);
                System.out.println("[SERVER] Encrypted response (Base64): "
                        + java.util.Base64.getEncoder().encodeToString(encryptedResponse));
                System.out.println("[SERVER] Sending encrypted response to client...");
                // The network still receives the original binary length-prefixed frame,
                // not the Base64 display string.
                CryptoUtils.writeFrame(out, encryptedResponse);
            }
        }
    }
}
