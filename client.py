# Jhaymie Aganon
# 147114235
# End-To-End Encryption Client
import socket
import threading
import sys
import base64
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES

# Server 
HOST = "127.0.0.1"
PORT = 5555

# Generate a new RSA key pair on client startup
rsa_key = RSA.generate(2048)
private_key = rsa_key.export_key()
public_key = rsa_key.publickey().export_key()

session_key = None  # This will hold the AES session key sent from the server

# Encrypt a plaintext message using AES-GCM mode
def encrypt_message(message):
    cipher = AES.new(session_key, AES.MODE_GCM)  # AES-GCM provides encryption + authentication
    ciphertext, tag = cipher.encrypt_and_digest(message.encode())  # Encrypt and create tag
    
    # Combine nonce + tag + ciphertext into one binary message and encode to base64
    return base64.b64encode(cipher.nonce + tag + ciphertext).decode()

# Decrypt a base64-encoded message using the current AES session key
def decrypt_message(encrypted_message):
    global session_key
    try:
        raw = base64.b64decode(encrypted_message)  # Decode the base64-encoded message
        nonce, tag, ciphertext = raw[:16], raw[16:32], raw[32:]  # Extract nonce, tag, and ciphertext
        cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)  # Reconstruct AES cipher
        return cipher.decrypt_and_verify(ciphertext, tag).decode()  # Decrypt and verify tag
    except Exception as e:
        return f"[ERROR] Decryption failed: {e}"  # if message tampered or key mismatch

# Thread to handle receiving and decrypting messages from the server
def receive_messages(client_socket):
    global session_key
    while True:
        try:
            encrypted_msg = client_socket.recv(4096).decode().strip()
            if not encrypted_msg:
                print("[-] Server closed the connection.")
                break

            # If message looks like a new AES key try to decrypt it as such
            try:
                possible_key = base64.b64decode(encrypted_msg)
                if len(possible_key) > 256:  # Not a likely key — decrypt as normal message
                    decrypted_msg = decrypt_message(encrypted_msg)
                else:
                    # decrypt new AES key (received during room switch)
                    rsa_cipher = PKCS1_OAEP.new(rsa_key)
                    session_key = rsa_cipher.decrypt(possible_key)
                    print("\n[INFO] Switched room. AES key updated.")
                    continue
            except:
                decrypted_msg = decrypt_message(encrypted_msg)

            sys.stdout.write(f"\r{decrypted_msg}\n> ")
            sys.stdout.flush()
        except Exception as e:
            print(f"[-] Connection lost: {e}")
            break
    client_socket.close()

# Thread to read user input, encrypt it, and send to server
def send_messages(client_socket):
    while True:
        try:
            message = input("> ")
            if message.lower() in ["/exit", "exit"]:
                client_socket.send(b"exit")
                client_socket.close()
                break

            # Encrypt the user's message and send to the server
            encrypted = encrypt_message(message)
            client_socket.send(encrypted.encode())

        except Exception as e:
            print(f"[-] Error sending message: {e}")
            break

# Main function to set up client connection and threads
def main():
    global session_key

    try:
        # Connect to the chat server
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_socket.connect((HOST, PORT))

        # Step 1: Receive prompt and send username
        username_prompt = client_socket.recv(1024).decode()
        username = input(username_prompt)
        client_socket.send(username.encode())

        # Step 2: Wait for server to request public key, then send it
        server_req = client_socket.recv(1024).decode()
        if "Send your public key" in server_req:
            client_socket.send(public_key)

        # Step 3: Receive AES key (encrypted with our public key), and decrypt
        encrypted_key_b64 = client_socket.recv(4096).decode().strip()
        rsa_cipher = PKCS1_OAEP.new(rsa_key)
        session_key = rsa_cipher.decrypt(base64.b64decode(encrypted_key_b64))

        # Show basic instructions to the user
        print("\n[INFO] Joined 'default' room.")
        print("[INFO] Type your messages and press Enter to chat.")
        print("[INFO] Available commands:")
        print("   /new <room>     - Create and join a new room")
        print("   /switch <room>  - Join an existing room")
        print("   /list           - List available rooms")
        print("   /exit           - Leave the chat\n")

        # Launch receiving and sending threads
        threading.Thread(target=receive_messages, args=(client_socket,), daemon=True).start()
        threading.Thread(target=send_messages, args=(client_socket,), daemon=True).start()

        # Keep the main thread alive while background threads run
        threading.Event().wait()

    except Exception as e:
        print(f"[-] Connection failed: {e}")

# Start the client app
if __name__ == "__main__":
    main()