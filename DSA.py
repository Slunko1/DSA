import base64

import RSA
import hashlib
import zipfile
from pathlib import Path
from datetime import datetime

class DSA:
	def __init__(self):
		self.path_to_file = None

		self.file_hash = None
		self.sign_b64 = None

		self.file_name = None
		self.file_type = None
		self.file_size = None
		self.file_created = None
		self.file_modified = None

		self.save_to_path = None

		self.private_key = None
		self.public_key = None
		self.private_key_path = None
		self.public_key_path = None

		self.RSA = RSA.RSA()

	def load_file_details(self):
		file = Path(self.path_to_file)

		stats = file.stat()

		self.file_name = file.name
		self.file_type = file.suffix
		self.file_size = stats.st_size
		self.file_created = datetime.fromtimestamp(stats.st_ctime)
		self.file_modified = datetime.fromtimestamp(stats.st_mtime)

	def load_path_to_file(self, path_to_file):
		self.path_to_file = path_to_file

	def load_save_to_path(self, save_to_path):
		self.save_to_path = save_to_path

	def load_keys(self, private_key = None, public_key = None):
		self.private_key = private_key
		self.public_key = public_key

	def read_keys(self, key_file_path):
		with open(key_file_path, "rb") as file:
			key_data = file.read()

		if not key_data.startswith(b"RSA "):
			raise ValueError("Invalid key file format")

		try:
			decoded_key = self.decode_base64(key_data[4:]).decode("ascii")
			n, key = map(int, decoded_key.split(","))

			return n, key
		except:
			raise ValueError("Failed to decode key")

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

	def hash_file(self):
		try:
			with open(self.path_to_file, 'rb') as file:
				data = file.read()
			self.file_hash = hashlib.sha3_512(data).digest()
		except:
			raise ValueError("Failed to hash file")

	def sign(self):
		if self.path_to_file is None:
			raise ValueError("No file selected")

		if self.save_to_path is None:
			raise ValueError("No save directory selected")
		try:
			self.generate_keys()
		except:
			raise ValueError("Failed to generate keys")

		self.hash_file()
		hash_hex = self.file_hash.hex()

		sign, _ = self.RSA.encrypt(hash_hex, self.private_key)
		self.sign_b64 = self.encode_base64(sign.encode("ascii"))

		save_path = Path(self.save_to_path)
		sign_dir = save_path / "DSA"
		sign_dir.mkdir(parents=True, exist_ok=True)

		zip_path = sign_dir / f"{Path(self.file_name).stem}.zip"

		with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
			zipf.write(self.path_to_file, Path(self.path_to_file).name)
			zipf.writestr(Path(self.file_name).stem + ".sign", "RSA_SHA3-512 " + self.sign_b64)

		return zip_path

	def generate_keys(self):
		if not self.save_to_path:
			raise ValueError("No save directory selected")

		try:
			priv_key, pub_key = self.RSA.generate_keys()

			self.private_key = priv_key
			self.public_key = pub_key

			priv_key_text = f"{priv_key[0]},{priv_key[1]}".encode("ascii")
			pub_key_text = f"{pub_key[0]},{pub_key[1]}".encode("ascii")

			priv_key_b64 = self.encode_base64(priv_key_text)
			pub_key_b64 = self.encode_base64(pub_key_text)

			keys_path = Path(self.save_to_path) / "DSA" / "Keys"
			keys_path.mkdir(parents=True, exist_ok=True)

			with open(keys_path/f"{Path(self.file_name).stem}.priv", "w") as file:
				file.write("RSA " + priv_key_b64)

			with open(keys_path/f"{Path(self.file_name).stem}.pub", "w") as file:
				file.write("RSA " + pub_key_b64)

		except:
			raise ValueError("Failed to generate keys")

	def decrypt_hash(self, file_hash):
		return self.RSA.decrypt(file_hash, self.public_key)

	def encode_base64(self, key):
		return base64.b64encode(key).decode()

	def decode_base64(self, key):
		return base64.b64decode(key)

