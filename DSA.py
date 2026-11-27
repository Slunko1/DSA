import base64

import RSA
import hashlib

class DSA():
    def __init__(self):
        self.file_path = None
        self.private_key = None
        self.public_key = None

    def load_file(self, file_path):
        self.file_path = file_path

    def hash_file(self):
        try:
            with open(self.file_path, 'rb') as file:
                data = file.read()
            file_hash = hashlib.sha512(data).hexdigest()
        except:
            raise ValueError("Failed to hash file")

        return file_hash

    def get_hash(self, text):
        pass

    def encrypt_hash(self, file_hash, private_key):
        return RSA.encrypt(file_hash, private_key)

    def decrypt_hash(self, file_hash, public_key):
        return RSA.decrypt(file_hash, public_key)

    def convert_to_base64(self, key):
        return base64.b64encode(key.encode()).decode()
