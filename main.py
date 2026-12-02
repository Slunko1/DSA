import sys

from PyQt6.QtGui import QFontDatabase
from PyQt6.QtWidgets import QMessageBox
from PyQt6.QtWidgets import QDialog, QApplication
from PyQt6.uic import loadUi
from PyQt6.QtWidgets import QHeaderView
from PyQt6.QtWidgets import QTableWidgetItem
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QFileDialog

from pathlib import Path
import RSA
import DSA

SCRIPT_DIR = Path(__file__).resolve().parent
UI_PATH = SCRIPT_DIR / ("DSA_GUI.ui")
FONT_PATH = SCRIPT_DIR / "ARCADECLASSIC.ttf"

class UiScreen(QDialog):

	def __init__(self):
		super(UiScreen, self).__init__()
		loadUi(UI_PATH, self)

		self.file_path = None
		self.zip_path = None
		self.save_path = None

		self.private_key = None
		self.public_key = None

		self.DSA = DSA.DSA()

		self.fileToSign_Button.clicked.connect(lambda: self.load_file("file"))
		self.saveToPath_Button.clicked.connect(self.load_path_to_save)
		self.signAndExportZip_Button.clicked.connect(self.sign_file)

		self.browseZipFile_Button.clicked.connect(lambda: self.load_file("folder"))
		self.browsePublicKey_Button.clicked.connect(lambda: self.load_file("public_key"))
		self.verify_Button.clicked.connect(self.verify_file)

		self.generateKeyPair_Button.clicked.connect(self.generate_keys)
		self.saveToKeys_Button.clicked.connect(self.save_keys)
		self.saveToPathKey_Button.clicked.connect(self.load_path_to_save)

	def load_file(self, file_type):
		dialog_titles = {
			"file": "Select file to sign",
			"folder": "Select ZIP archive",
			"public_key": "Select public key"
		}

		file_path, _ = QFileDialog.getOpenFileName(self, dialog_titles.get(file_type, "Select file"))

		if not file_path:
			return

		try:
			if file_type == "file":
				self.DSA.load_path_to_file(file_path)
				self.DSA.load_file_details()
				self.load_file_details()
				self.pathToFile_Path.setText(file_path)

			elif file_type == "folder":
				self.DSA.path_to_folder = file_path
				self.pathToFileVerify_Path.setText(file_path)

			elif file_type == "public_key":
				self.DSA.extract_key_from_file(file_path)
				self.browsePublicKey_Path.setText(file_path)

			self.file_path = file_path

		except Exception as e:
			QMessageBox.critical(self, "File loading error", str(e))

	def load_path_to_save(self):
		path_to_save = QFileDialog.getExistingDirectory(self, "Select path")

		if path_to_save:
			self.DSA.load_save_to_path(path_to_save)
			self.saveToPath_Path.setText(path_to_save)

	def load_file_details(self):
		file_details = (
				"NAME: " + self.DSA.file_name + "\n"
				+ "PATH: " + str(self.DSA.path_to_file) + "\n"
				+ "TYPE: " + self.DSA.file_type + "\n"
				+ "SIZE: " + str(self.DSA.file_size) + " bytes\n"
				+ "CREATED AT: " + str(self.DSA.file_created) + "\n"
				+ "MODIFIED AT: " + str(self.DSA.file_modified)
		)

		self.fileDetails_TextField.setText(file_details)

	def generate_keys(self):
		try:
			self.DSA.generate_keys()

			public_key = self.DSA.public_key
			private_key = self.DSA.private_key

			self.publicKey_TextField.setText(public_key)
			self.privateKey_TextField.setText(private_key)

		except Exception as e:
			QMessageBox.critical(self, "Public key generation error", str(e))

	def save_keys(self):
		pass


	def sign_file(self):
		try:
			zip_path = self.DSA.sign()

			text = (
					"HASH (SHA3-512): " + self.DSA.file_hash.hex() + "\n"
					+ "SIGNATURE (BASE64): " + self.DSA.sign_b64 + "\n"
					+ "SIGNATURE FORMAT: RSA_SHA3-512 " + self.DSA.sign_b64 + "\n"
					+ "ZIP: " + str(zip_path)
			)

			self.fileDetails_TextField.setText(text)

		except Exception as e:
			QMessageBox.critical(self, "Signing error", str(e))

	def verify_file(self):
		try:
			result, public_key, file_hash, decrypted_hash = self.DSA.verify()

			if result:
				verification_result = "VALID DOCUMENT"
			else:
				verification_result = "INVALID DOCUMENT"

			text = (
					"HASH FROM DOCUMENT: " + str(file_hash) + "\n"
					+ "HASH FROM SIGNATURE: " + str(decrypted_hash) + "\n"
					+ "PUBLIC KEY: RSA " + str(public_key) + "\n"
					+ "\n"
					+ "RESULT: " + verification_result
			)

			self.results_TextField.setText(text)

		except Exception as e:
			QMessageBox.critical(self, "Verification error", str(e))

if __name__ == "__main__":
	app = QApplication(sys.argv)

	# nacitanie fontu
	QFontDatabase.addApplicationFont(str(FONT_PATH))

	ui = UiScreen()
	ui.setFixedSize(ui.size())
	ui.show()

	sys.exit(app.exec())
