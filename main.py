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

		self.fileToSign_Button.clicked.connect(self.load_file, "file")
		self.saveToPath_Button.clicked.connect(self.load_path_to_save)
		self.signAndExportZip_Button.clicked.connect(self.sign_file)

		self.browseZipFile_Button.clicked.connect(self.load_file, "folder")


	def load_file(self, type):
		self.file_path, _ = QFileDialog.getOpenFileName(self, f"Select {type}")

		if type == "file":
			self.load_file_details()
			self.DSA.load_path_to_file(self.file_path)

	def load_path_to_save(self):
		path_to_save = QFileDialog.getExistingDirectory(self, "Select path")

		if path_to_save:
			self.DSA.load_save_to_path(path_to_save)
			self.saveToPath_Path.setText(path_to_save)

	def load_file_details(self):
		file_details = (
				"NAME: " + self.DSA.file_name + "\n"
				+ "TYPE: " + self.DSA.file_type + "\n"
				+ "SIZE: " + str(self.DSA.file_size) + " bytes\n"
				+ "CREATED AT: " + str(self.DSA.file_created) + "\n"
				+ "MODIFIED AT: " + str(self.DSA.file_modified)
		)

		self.fileDetails_TextField.setText(file_details)

	def sign_file(self):
		try:
			zip_path = self.DSA.sign()

			text = (
					"HASH: " + self.DSA.file_hash.hex() + "\n"
					+ "HASH IN BASE64: " + self.DSA.sign_b64 + "\n"
					+ "SIGNATURE: RSA_SHA3-512 " + self.DSA.sign_b64 + "\n"
					+ "ZIP: " + str(zip_path)
			)

			self.fileDetails_TextField.setText(text)

		except Exception as e:
			QMessageBox.critical(self, "Signing error", str(e))
			print("SIGNING ERROR:", repr(e), flush=True)

	def verify_file(self):
		try:
			self.DSA.verify(self.DSA.path_to_file, self.zip_path)




if __name__ == "__main__":
	app = QApplication(sys.argv)

	# nacitanie fontu
	QFontDatabase.addApplicationFont(str(FONT_PATH))

	ui = UiScreen()
	ui.setFixedSize(ui.size())
	ui.show()

	sys.exit(app.exec())
