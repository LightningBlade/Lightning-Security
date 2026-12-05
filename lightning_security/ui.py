from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QMessageBox, QFileDialog, QTextEdit
)
from PySide6.QtCore import QThread, Signal, QTimer
from .engine import RealtimeMonitor, load_hash_signatures, scan_path
from .security import windows_supported
from .virustotal import VirusTotalError, lookup_hash, upload_and_wait
from .auto_updater import check_for_update, download_verified_update
import os

STYLE = """QMainWindow,QWidget{background:#0b1020;color:#e8efff;font-family:'Segoe UI'}
QLabel#muted{color:#91a0bd}
QFrame#panel{background:#141d33;border:1px solid #263452;border-radius:14px}
QPushButton{background:#6c5ce7;color:white;border:0;border-radius:9px;padding:11px 16px;font-weight:600}
QPushButton#secondary{background:#24314d}
QTextEdit{background:#10182b;border:1px solid #263452;border-radius:8px}"""


class ScanWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, folder):
        super().__init__()
        self.folder = folder

    def run(self):
        try:
            self.completed.emit(scan_path(self.folder, load_hash_signatures()))
        except Exception as exc:
            self.failed.emit(str(exc))


class VirusTotalWorker(QThread):
    completed = Signal(object)
    missing = Signal(str)
    failed = Signal(str)

    def __init__(self, path, upload=False):
        super().__init__()
        self.path = path
        self.upload = upload

    def run(self):
        try:
            if self.upload:
                result = upload_and_wait(self.path)
            else:
                result = lookup_hash(self.path)
            if result is None:
                self.missing.emit(self.path)
            else:
                self.completed.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class UpdateWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)
    def run(self):
        try:
            self.completed.emit(check_for_update("0.3.0"))
        except Exception as exc:
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    threat_event = Signal(object)

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Lightning Security")
        self.resize(960, 680)
        self.setMinimumSize(760, 540)
        self.setStyleSheet(STYLE)
        self.monitor = None
        self.watch_folder = None
        self.scan_worker = None
        self.vt_worker = None
        self.update_worker = None
        self.threat_event.connect(self.show_finding)

        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)

        top = QHBoxLayout()
        brand = QLabel("⚡ LIGHTNING SECURITY")
        brand.setStyleSheet("font-size:23px;font-weight:800")
        top.addWidget(brand)
        top.addStretch()
        self.status = QLabel("ENGINE READY")
        top.addWidget(self.status)
        layout.addLayout(top)

        hero = QFrame()
        hero.setObjectName("panel")
        hb = QVBoxLayout(hero)
        title = QLabel("Independent protection engine")
        title.setStyleSheet("font-size:26px;font-weight:700")
        hb.addWidget(title)
        hb.addWidget(QLabel("Local signature scanning and opt-in real-time file monitoring."))
        self.os = QLabel("Checking Windows compatibility…")
        self.os.setObjectName("muted")
        hb.addWidget(self.os)
        layout.addWidget(hero)

        cards = QHBoxLayout()
        self.engine_card = self.card("LIGHTNING DETECTION ENGINE", "Loading local signatures…")
        self.monitor_card = self.card("REAL-TIME FILE MONITOR", "Stopped")
        cards.addWidget(self.engine_card)
        cards.addWidget(self.monitor_card)
        layout.addLayout(cards)

        actions = QHBoxLayout()
        scan_button = QPushButton("Scan a folder")
        scan_button.clicked.connect(self.scan_folder)
        actions.addWidget(scan_button)
        start_button = QPushButton("Start real-time monitoring")
        start_button.clicked.connect(self.start_monitor)
        actions.addWidget(start_button)
        stop_button = QPushButton("Stop monitoring")
        stop_button.setObjectName("secondary")
        stop_button.clicked.connect(self.stop_monitor)
        actions.addWidget(stop_button)
        layout.addLayout(actions)

        online_button = QPushButton("Scan with VirusTotal")
        online_button.clicked.connect(self.scan_with_virustotal)
        layout.addWidget(online_button)

        update_button = QPushButton("Check for updates")
        update_button.setObjectName("secondary")
        update_button.clicked.connect(self.check_updates)
        layout.addWidget(update_button)

        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setPlaceholderText("Lightning Security scan results and detection events appear here.")
        layout.addWidget(self.log, 1)

        note = QLabel(
            "Development build: built-in detection currently covers the EICAR test file "
            "and exact SHA-256 signatures in a local database. It is not a complete antivirus. "
            "Monitoring reports events but does not automatically delete or quarantine files. "
            "Online VirusTotal checks require a personal API key. Hash lookups do not upload files. " 
            "Uploading a file sends its contents to VirusTotal and may share it with security partners; " 
            "the app asks before uploading. Keep Windows security protections enabled until this product has been independently tested."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        ok, message = windows_supported()
        self.os.setText(message)
        self.status.setText("READY" if ok else "UNSUPPORTED")
        QTimer.singleShot(5000, self.check_updates)
        try:
            signatures = load_hash_signatures()
            self.engine_card.value_label.setText(f"Active · {len(signatures)} local hash signatures + EICAR test detection")
        except Exception as exc:
            self.engine_card.value_label.setText("Signature database error")
            self.log.append(f"Signature database error: {exc}")

    def card(self, name, value):
        frame = QFrame()
        frame.setObjectName("panel")
        layout = QVBoxLayout(frame)
        heading = QLabel(name)
        heading.setStyleSheet("color:#91a0bd;font-size:11px;font-weight:700")
        value_label = QLabel(value)
        value_label.setWordWrap(True)
        value_label.setStyleSheet("font-size:16px;font-weight:700")
        layout.addWidget(heading)
        layout.addWidget(value_label)
        frame.value_label = value_label
        return frame

    def scan_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Choose folder to scan")
        if not folder:
            return
        self.status.setText("SCANNING")
        self.scan_worker = ScanWorker(folder)
        self.scan_worker.completed.connect(self.scan_completed)
        self.scan_worker.failed.connect(self.scan_failed)
        self.scan_worker.start()

    def check_updates(self):
        self.status.setText("CHECKING FOR UPDATES")
        self.update_worker = UpdateWorker()
        self.update_worker.completed.connect(self.update_check_completed)
        self.update_worker.failed.connect(self.update_check_failed)
        self.update_worker.start()

    def update_check_completed(self, update):
        self.status.setText("READY")
        if not update:
            QMessageBox.information(self, "Lightning Security", "You are using the latest version.")
            return
        answer = QMessageBox.question(
            self, "Update available",
            f"Lightning Security {update['version']} is available. Download and verify the installer now?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        try:
            installer = download_verified_update(update)
            answer = QMessageBox.question(
                self, "Installer verified",
                "The signed manifest and SHA-256 were verified. Run the installer now? Windows may ask for administrator permission.",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer == QMessageBox.Yes:
                os.startfile(str(installer), "runas")
                self.close()
        except Exception as exc:
            QMessageBox.warning(self, "Update failed", str(exc))

    def update_check_failed(self, message):
        self.status.setText("READY")
        QMessageBox.warning(self, "Update check failed", message)

    def scan_with_virustotal(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a file for online reputation scan")
        if not path:
            return
        self.status.setText("CHECKING VIRUSTOTAL")
        self.log.append("Checking VirusTotal for file hash (file contents are not uploaded in this step): " + path)
        self.vt_worker = VirusTotalWorker(path)
        self.vt_worker.completed.connect(self.virustotal_completed)
        self.vt_worker.missing.connect(self.virustotal_hash_missing)
        self.vt_worker.failed.connect(self.virustotal_failed)
        self.vt_worker.start()

    def virustotal_hash_missing(self, path):
        self.status.setText("WAITING FOR CONSENT")
        answer = QMessageBox.question(
            self,
            "File not found on VirusTotal",
            "VirusTotal has no existing report for this file.\n\n"
            "Do you want to upload the file contents to VirusTotal for analysis?\n\n"
            "IMPORTANT: Submitted files may be shared with VirusTotal security partners "
            "and the security community. Do not upload private, confidential, or sensitive files. "
            "The upload limit in this version is 32 MiB.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            self.status.setText("READY")
            self.log.append("VirusTotal upload cancelled. No file contents were sent.")
            return
        self.status.setText("UPLOADING TO VIRUSTOTAL")
        self.vt_worker = VirusTotalWorker(path, upload=True)
        self.vt_worker.completed.connect(self.virustotal_completed)
        self.vt_worker.failed.connect(self.virustotal_failed)
        self.vt_worker.start()

    def virustotal_completed(self, result):
        self.status.setText("READY")
        self.log.append(
            "VirusTotal report: "
            f"{result['malicious']} malicious, {result['suspicious']} suspicious, "
            f"{result['undetected']} undetected, {result['total']} engines reporting."
        )
        self.log.append("SHA-256: " + result["sha256"])
        if result["detections"]:
            for detection in result["detections"]:
                self.log.append(
                    f"  {detection['engine']}: {detection['category']} — {detection['result']}"
                )
        else:
            self.log.append("No malicious/suspicious detections reported. This is not a guarantee the file is safe.")
        self.log.append("VirusTotal report ID: " + result["permalink"])

    def virustotal_failed(self, message):
        self.status.setText("READY")
        QMessageBox.warning(self, "VirusTotal scan failed", message)

    def scan_completed(self, summary):
        self.status.setText("READY")
        self.log.append(
            f"Scan complete: {summary.scanned} files scanned, "
            f"{summary.skipped} skipped, {len(summary.findings)} detection(s)."
        )
        for finding in summary.findings:
            self.show_finding(finding)
        if not summary.findings:
            self.log.append("No matches in this scan. This does NOT prove the system is clean.")

    def scan_failed(self, message):
        self.status.setText("ERROR")
        QMessageBox.warning(self, "Scan failed", message)

    def start_monitor(self):
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to monitor")
        if not folder:
            return
        try:
            self.monitor = RealtimeMonitor(
                lambda finding: self.threat_event.emit(finding),
                load_hash_signatures(),
            )
            self.monitor.start([folder])
            self.watch_folder = folder
            self.monitor_card.value_label.setText("Running · " + folder)
            self.log.append("Real-time file monitoring started for: " + folder)
        except Exception as exc:
            self.monitor = None
            QMessageBox.warning(self, "Monitoring unavailable", str(exc))

    def stop_monitor(self):
        if self.monitor:
            self.monitor.stop()
            self.monitor = None
        self.monitor_card.value_label.setText("Stopped")
        self.log.append("Real-time file monitoring stopped.")

    def show_finding(self, finding):
        self.log.append(
            f"{finding.verdict}: {finding.path} | {finding.reason} | SHA-256 {finding.sha256}"
        )

    def closeEvent(self, event):
        self.stop_monitor()
        event.accept()
