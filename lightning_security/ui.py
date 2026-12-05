from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QMessageBox, QFileDialog, QTextEdit
)
from PySide6.QtCore import QThread, Signal
from .engine import RealtimeMonitor, load_hash_signatures, scan_path
from .security import windows_supported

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

        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setPlaceholderText("Lightning Security scan results and detection events appear here.")
        layout.addWidget(self.log, 1)

        note = QLabel(
            "Development build: built-in detection currently covers the EICAR test file "
            "and exact SHA-256 signatures in a local database. It is not a complete antivirus. "
            "Monitoring reports events but does not automatically delete or quarantine files. "
            "Keep Windows security protections enabled until this product has been independently tested."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        ok, message = windows_supported()
        self.os.setText(message)
        self.status.setText("READY" if ok else "UNSUPPORTED")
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
