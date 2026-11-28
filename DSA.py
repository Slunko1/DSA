import base64

import RSA
import hashlib

class DSA:
    def __init__(self):
        self.file_path = None
        self.private_key = None
        self.public_key = None
        self.private_key_path = None
        self.public_key_path = None

    def load_keys(self, private_key = None, public_key = None):
        self.private_key = private_key
        self.public_key = public_key

    def read_keys(self, key_file_path):
        with open(key_file_path, 'rb') as file:
            key_data = file.read()

        if not key_data.startswith(b'RSA '):
            raise ValueError("Invalid key file format")

        key = key_data[4:] # odstran "RSA "

        try:
            decoded_key = self.decode_base64(key)
        except:
            raise ValueError("Failed to decode key")

        return decoded_key

    def extract_keys_from_file(self):
        if self.public_key_path is not None:
            try:
                self.public_key = self.read_keys(self.public_key_path)
            except:
                raise ValueError("Failed to load public key")
        if self.private_key_path is not None:
            try:
                self.private_key = self.read_keys(self.private_key_path)
            except:
                raise ValueError("Failed to load private key")

    def load_file(self, file_path):
        self.file_path = file_path

    def hash_file(self):
        try:
            with open(self.file_path, 'rb') as file:
                data = file.read()
            file_hash = hashlib.sha3_512(data).digest()
        except:
            raise ValueError("Failed to hash file")

        return file_hash

    def encrypt_hash(self, file_hash):
        return RSA.encrypt(file_hash, self.private_key)

    def decrypt_hash(self, file_hash):
        return RSA.decrypt(file_hash, self.public_key)

    def encode_base64(self, key):
        return base64.b64encode(key).decode()
    def decode_base64(self, key):
        return base64.b64decode(key)

