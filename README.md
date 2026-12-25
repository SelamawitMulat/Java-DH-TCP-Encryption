# Java TCP Client-Server with Diffie-Hellman and AES-GCM Encryption

## Overview

This project demonstrates secure communication between a Java TCP client and server by integrating **Diffie-Hellman key exchange** with **AES-GCM symmetric encryption**.

The client and server establish a shared secret using the Diffie-Hellman key exchange protocol. This shared secret is then used to derive an encryption key for protecting messages exchanged over the TCP connection.

The project demonstrates how key exchange and symmetric encryption can work together to provide confidentiality and message integrity.

## Features

- TCP-based client-server communication
- Diffie-Hellman key exchange for establishing a shared secret
- AES-GCM encryption and decryption of messages
- Secure key derivation from the shared secret
- Encrypted message transmission between client and server
- Console output for observing encrypted and decrypted messages
- Java implementation using built-in cryptographic libraries

## Technologies Used

- Java
- TCP / Socket Programming
- Diffie-Hellman Key Exchange
- AES-GCM Symmetric Encryption
- Java Cryptography Architecture (JCA)

## Project Structure

```text
Java-DH-TCP-Encryption/
│
├── CryptoUtils.java   # Cryptographic utilities and encryption logic
├── DHClient.java      # Client-side Diffie-Hellman operations
├── DHServer.java      # Server-side Diffie-Hellman operations
├── TCPClient.java     # TCP client and encrypted messaging
├── TCPServer.java     # TCP server and encrypted messaging
└── .gitignore         # Excludes compiled and unnecessary files
```

## How It Works

1. The TCP client connects to the server.
2. The client and server perform a Diffie-Hellman key exchange.
3. Both parties independently derive the same shared secret.
4. A cryptographic key is derived from the shared secret.
5. The client encrypts a message using AES-GCM and sends it to the server.
6. The server decrypts the received message and processes it.
7. The server encrypts its response and sends it back to the client.
8. The client decrypts the response and displays the original message.

## Requirements

- Java Development Kit (JDK 17 or compatible version)
- Command Prompt or PowerShell
- Git (optional, for cloning the repository)

## How to Run

### 1. Clone the Repository

```bash
git clone https://github.com/SelamawitMulat/Java-DH-TCP-Encryption.git
```

### 2. Navigate to the Project Directory

```bash
cd Java-DH-TCP-Encryption
```

### 3. Compile the Java Files

```bash
javac *.java
```

### 4. Start the Server

Open a terminal and run:

```bash
java TCPServer
```

The server will start listening for incoming client connections.

### 5. Start the Client

Open a second terminal in the project directory and run:

```bash
java TCPClient localhost 1234
```

You can now enter messages and observe the encrypted client-server communication.

Type `close` to end the messaging session if supported by the application.

## Cryptographic Concepts

### Diffie-Hellman Key Exchange

Diffie-Hellman allows two parties to establish a shared secret over a communication channel without directly transmitting the secret itself.

### AES-GCM Encryption

AES-GCM is a symmetric authenticated encryption algorithm that provides:

- **Confidentiality:** Protects message contents from being read by unauthorized parties.
- **Integrity:** Detects unauthorized modification of encrypted messages.
- **Authentication:** Verifies that the encrypted message has not been tampered with.

## Learning Objectives

This project was developed to explore and practice:

- Java network programming
- TCP client-server architecture
- Cryptographic key exchange
- Symmetric encryption
- Secure message transmission
- Integration of networking and cryptography

## Disclaimer

This project is an educational implementation intended to demonstrate cryptographic concepts and secure communication techniques. It is not a production-ready secure messaging system.

## Author

**Selamawit Mulat Getaneh**

GitHub: [SelamawitMulat](https://github.com/SelamawitMulat)

Software Engineering Student | Cybersecurity

