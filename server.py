# Jhaymie Aganon
# 147114235
# End-To-End Encryption Server
import socket
import threading
import base64
import datetime
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes

# Server IP and Port configuration
HOST = "127.0.0.1"
PORT = 5555

# Room structure: room name → list of clients + AES key
rooms = {
    "default": {
        "clients": [],
        "aes_key": get_random_bytes(16)  # Generate a unique AES key per room
    }
}

# Client info: socket → {username, room, pubkey}
clients = {}

# Encrypt a message using AES-GCM (for confidentiality + integrity)
def encrypt_for_room(message, aes_key):
    cipher = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode())
    return base64.b64encode(cipher.nonce + tag + ciphertext)

# Encrypt AES key using client’s RSA public key (PKCS1_OAEP)
def encrypt_aes_key_for_client(client_pubkey, aes_key):
    rsa_cipher = PKCS1_OAEP.new(RSA.import_key(client_pubkey))
    encrypted_key = rsa_cipher.encrypt(aes_key)
    return base64.b64encode(encrypted_key)

# Send a message to all clients in a room (except optional sender)
def broadcast(message, room_name, sender_socket=None):
    for client in rooms[room_name]["clients"][:]:  # create copy to avoid issues while removing
        if client != sender_socket:
            try:
                client.send(message)
            except:
                # Handle disconnects or broken sockets
                client.close()
                rooms[room_name]["clients"].remove(client)
                clients.pop(client, None)

# Handle a new client connection
def handle_client(client_socket, address):
    print(f"[+] New connection from {address}")
    try:
        # Step 1: Get username from client
        client_socket.send("Enter your username: ".encode())
        username = client_socket.recv(1024).decode().strip()

        room_name = "default"  # Initial room

        # Step 2: Receive client's RSA public key
        client_socket.send("Send your public key: ".encode())
        public_key = client_socket.recv(4096)

        # Save client info and add to default room
        clients[client_socket] = {"username": username, "room": room_name, "pubkey": public_key}
        rooms[room_name]["clients"].append(client_socket)
        print(f"[+] {username} joined chat room '{room_name}'")

        # Step 3: Send encrypted AES key for this room
        aes_key = rooms[room_name]["aes_key"]
        encrypted_aes_key = encrypt_aes_key_for_client(public_key, aes_key)
        client_socket.send(encrypted_aes_key)

        # Welcome message
        client_socket.send(encrypt_for_room("Welcome!", aes_key))

        # Notify others
        broadcast(encrypt_for_room(f"[SERVER] {username} has joined the chat.", aes_key), room_name, sender_socket=None)

        # Main message handling loop
        while True:
            encrypted_msg = client_socket.recv(4096)
            if not encrypted_msg:
                break  # Disconnected

            # Attempt to decrypt the received message
            try:
                raw = base64.b64decode(encrypted_msg)
                nonce, tag, ciphertext = raw[:16], raw[16:32], raw[32:]
                aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
                plaintext = aes_cipher.decrypt_and_verify(ciphertext, tag).decode().strip()
            except Exception as e:
                print(f"[!] Failed to decrypt message from {username}: {e}")
                continue

            # Command Handling

            if plaintext.startswith("/new "):
                # Create and join a new room
                new_room = plaintext.split("/new", 1)[1].strip()
                if not new_room:
                    continue

                # Leave current room
                rooms[room_name]["clients"].remove(client_socket)
                broadcast(encrypt_for_room(f"[SERVER] {username} left the chat.", aes_key), room_name)

                # Create new room if it doesn't exist
                if new_room not in rooms:
                    rooms[new_room] = {
                        "clients": [],
                        "aes_key": get_random_bytes(16)
                    }

                # Update room reference
                rooms[new_room]["clients"].append(client_socket)
                clients[client_socket]["room"] = new_room
                room_name = new_room
                aes_key = rooms[room_name]["aes_key"]

                # Send new room AES key (encrypted)
                encrypted_aes_key = encrypt_aes_key_for_client(public_key, aes_key)
                client_socket.send(encrypted_aes_key)

                broadcast(encrypt_for_room(f"[SERVER] {username} has joined {room_name}.", aes_key), room_name)
                continue

            elif plaintext.startswith("/switch "):
                # Join an existing room
                target_room = plaintext.split("/switch", 1)[1].strip()
                if not target_room or target_room not in rooms:
                    client_socket.send(encrypt_for_room(
                        f"[SERVER] Room '{target_room}' does not exist. Use /list to view rooms.", aes_key))
                    continue

                if target_room == room_name:
                    client_socket.send(encrypt_for_room(
                        f"[SERVER] You are already in '{room_name}'.", aes_key))
                    continue

                # Leave current room
                rooms[room_name]["clients"].remove(client_socket)
                broadcast(encrypt_for_room(f"[SERVER] {username} left the chat.", aes_key), room_name)

                # Join new room
                rooms[target_room]["clients"].append(client_socket)
                clients[client_socket]["room"] = target_room
                room_name = target_room
                aes_key = rooms[room_name]["aes_key"]

                # Send updated AES key
                encrypted_aes_key = encrypt_aes_key_for_client(public_key, aes_key)
                client_socket.send(encrypted_aes_key)

                broadcast(encrypt_for_room(f"[SERVER] {username} has joined {room_name}.", aes_key), room_name)
                continue

            elif plaintext == "/list":
                # List all room names
                available = "\n".join(rooms.keys())
                client_socket.send(encrypt_for_room(f"[SERVER] Available rooms:\n{available}", aes_key))
                continue

            elif plaintext == "/exit":
                # Disconnect client
                break

            # Handle normal chat messages
            try:
                timestamp = datetime.datetime.now().strftime("%H:%M")
                tagged_message = f"[{timestamp}] [{username}]: {plaintext}"

                # Encrypt message before broadcasting
                cipher = AES.new(aes_key, AES.MODE_GCM)
                ct, tag = cipher.encrypt_and_digest(tagged_message.encode())
                final_msg = base64.b64encode(cipher.nonce + tag + ct)

                broadcast(final_msg, room_name, sender_socket=client_socket)
            except Exception as e:
                print(f"[!] Failed to encrypt or broadcast message from {username}: {e}")

    except Exception as e:
        print(f"[!] Error with client: {e}")

    finally:
        # Cleanup on disconnect
        user = clients.pop(client_socket, None)
        if user:
            room_name = user["room"]
            username = user["username"]
            aes_key = rooms[room_name]["aes_key"]

            print(f"[-] {username} left '{room_name}'")

            if client_socket in rooms[room_name]["clients"]:
                rooms[room_name]["clients"].remove(client_socket)

            # Delete room if empty and not the default room
            if not rooms[room_name]["clients"] and room_name != "default":
                del rooms[room_name]
                print(f"[!] Deleted empty room '{room_name}'")

            broadcast(encrypt_for_room(f"[SERVER] {username} has left the chat.", aes_key), room_name)

        client_socket.close()

# Start the server and listen for clients
def start_server():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # Reuse port quickly after exit
    server_socket.bind((HOST, PORT))
    server_socket.listen(5)
    print(f"[+] Server listening on {HOST}:{PORT}")

    while True:
        client_socket, addr = server_socket.accept()
        threading.Thread(target=handle_client, args=(client_socket, addr), daemon=True).start()

# Launch the server
if __name__ == "__main__":
    start_server()
