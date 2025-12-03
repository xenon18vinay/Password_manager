import json
import os
import hashlib
import base64
from getpass import getpass

from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

SALT = b'HV\x19\xac\xe5\x08S\x92\xba"q\xf8\xa5=\xd7\xcf\xc4\xf8\xdb\xeb\xb2\xd4\xc8\xc2U\x8b\x91,\x8bq\xb2\x18'


class PasswordManager:
    def __init__(self, master_key_hash):
        self.master_key_hash = master_key_hash
        self.file_path = "password.json"

        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, 'r') as f:
                    self.info = json.loads(f.read())
            except json.JSONDecodeError:
                self.info = {}
        else:
            self.info = {}

    def derive_key(self):
        return PBKDF2(self.master_key_hash, SALT, dkLen=32)

    def encrypt(self, message):
        key = self.derive_key()
        iv = os.urandom(16)
        cipher = AES.new(key, AES.MODE_CBC, iv)

        if isinstance(message, str):
            message = message.encode()

        ciphered_data = cipher.encrypt(pad(message, AES.block_size))
        encrypted_string = base64.b64encode(iv + ciphered_data).decode('utf-8')
        return encrypted_string

    def decrypt(self, encrypted_string):
        try:
            key = self.derive_key()
            encrypted_data = base64.b64decode(encrypted_string)

            iv = encrypted_data[:16]
            ciphered_data = encrypted_data[16:]

            cipher = AES.new(key, AES.MODE_CBC, iv)
            decrypted = unpad(cipher.decrypt(ciphered_data), AES.block_size)
            return decrypted.decode('utf-8')
        except Exception:
            return "Decryption Error"

    def add(self, service, username, password):
        encrypted_user = self.encrypt(username)
        encrypted_pass = self.encrypt(password)
        self.info[service] = [encrypted_user, encrypted_pass]
        print(f"Added {service}")

    def remove(self, service):
        if service in self.info:
            del self.info[service]
            print(f"Removed {service}")
        else:
            print("Service not found")

    def get_details(self, service):
        if service in self.info:
            enc_user, enc_pass = self.info[service]
            return self.decrypt(enc_user), self.decrypt(enc_pass)
        return None

    def list_services(self):
        if not self.info:
            print("No data")
            return

        for service in self.info:
            print(f"- {service}")

    def save(self):
        with open(self.file_path, 'w') as f:
            f.write(json.dumps(self.info, indent=2))
        print("Saved")


def authenticate():
    h = hashlib.sha256()

    if os.path.exists("masterkey.txt"):
        master_input = input("Master Key: ")
        h.update(master_input.encode())
        hashed_input = h.hexdigest()

        with open('masterkey.txt', 'r') as file:
            correct_key = file.read().strip()

        if hashed_input == correct_key:
            return correct_key
        else:
            print("Invalid key")
            return None
    else:
        print("Setup new master key")
        master_input = input("New Key: ")
        confirm_input = input("Confirm: ")

        if master_input != confirm_input:
            print("Keys do not match")
            return None

        h.update(master_input.encode())
        hashed_input = h.hexdigest()

        with open("masterkey.txt", "w") as file:
            file.write(hashed_input)

        print("Key set. Restart application.")
        return None


def main():
    master_key_hash = authenticate()

    if not master_key_hash:
        return

    manager = PasswordManager(master_key_hash)

    while True:
        try:
            operation = input(">> ").lower().strip()

            if operation == "exit":
                manager.save()
                break

            elif operation == "add":
                service = input('Service: ')
                username = input('Username: ')
                password = input('Password: ')
                manager.add(service, username, password)

            elif operation == "remove":
                service = input('Service: ')
                manager.remove(service)

            elif operation == "get":
                service = input('Service: ')
                details = manager.get_details(service)
                if details:
                    user, pwd = details
                    print(f"User: {user}")
                    print(f"Pass: {pwd}")
                else:
                    print("Not found")

            elif operation == "list":
                manager.list_services()

            elif operation == "help":
                print("Commands: add, remove, get, list, exit")

            else:
                print("Unknown command")
        except Exception as e:
            print(f"Error: {e}")


if __name__ == '__main__':
    main()