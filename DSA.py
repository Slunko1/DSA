import base64

import RSA
import hashlib
import zipfile
from pathlib import Path

class DSA:
    def __init__(self):
        self.file_path = None
        self.save_to_path = None
        self.file_name = None
        self.file_hash = None
        self.private_key = None
        self.public_key = None
        self.private_key_path = None
        self.public_key_path = None

        self.RSA = RSA.RSA()

    def load_file_name(self, file_name):
        self.file_name = file_name

    def load_path(self, save_to_path):
        self.save_to_path = save_to_path

    def load_keys(self, private_key = None, public_key = None):
        self.private_key = private_key
        self.public_key = public_key

    def read_keys(self, key_file_path):
        with open(key_file_path, 'rb') as file:
            key_data = file.read()

        if key_data[:4] != b"RSA ":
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
            self.file_hash = hashlib.sha3_512(data).digest()
        except:
            raise ValueError("Failed to hash file")

    def sign(self):
        self.hash_file()

        sign = self.encrypt_hash(self.file_hash)
        sign_b64 = self.encode_base64(sign)

        try:
            sign_path = (self.save_to_path/"DSA"/"signed"/(Path(self.file_name).stem + ".sign"))
            sign_path.parent.mkdir(parents=True, exist_ok=True)

            with open(sign_path, "w") as file:
                file.write("RSA_SHA3-512 " + sign_b64)

            zip_path = sign_path.parent / "signed.zip"

            with zipfile.ZipFile(zip_path, "w") as zipf:
                zipf.write(self.file_path, Path(self.file_path).name)
                zipf.write(sign_path, sign_path.name)

        except:
            raise ValueError("Failed to sign file")

    def generate_keys(self):
        try:
            priv_key, pub_key = self.RSA.generate_keys()

            self.private_key = self.encode_base64(priv_key)
            self.public_key = self.encode_base64(pub_key)

            with open(self.save_to_path/"DSA"/"keys"/".priv", "w") as file:
                file.write("RSA " + self.private_key)

            with open(self.save_to_path/"DSA"/"keys"/".pub", "w") as file:
                file.write("RSA " + self.public_key)

        except:
            raise ValueError("Failed to generate keys")

    def encrypt_hash(self, file_hash):
        return self.RSA.encrypt(file_hash, self.private_key)

    def decrypt_hash(self, file_hash):
        return self.RSA.decrypt(file_hash, self.public_key)

    def encode_base64(self, key):
        return base64.b64encode(key).decode()

    def decode_base64(self, key):
        return base64.b64decode(key)

