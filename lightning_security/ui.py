from PySide6.QtWidgets import QMainWindow,QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QFrame,QMessageBox,QFileDialog,QTextEdit
from PySide6.QtCore import QThread,Signal
from .security import windows_supported,defender_status,firewall_status
STYLE="""QMainWindow,QWidget{background:#0b1020;color:#e8efff;font-family:'Segoe UI'} QLabel#muted{color:#91a0bd} QFrame#panel{background:#141d33;border:1px solid #263452;border-radius:14px} QPushButton{background:#6c5ce7;color:white;border:0;border-radius:9px;padding:11px 16px;font-weight:600} QPushButton#secondary{background:#24314d} QTextEdit{background:#10182b;border:1px solid #263452;border-radius:8px}"""
class Worker(QThread):
    done=Signal(str,str)
    def run(self): self.done.emit(defender_status(),firewall_status())
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle("Lightning Security"); self.resize(960,680); self.setMinimumSize(760,540); self.setStyleSheet(STYLE)
        root=QWidget(); self.setCentralWidget(root); layout=QVBoxLayout(root); layout.setContentsMargins(28,24,28,24); layout.setSpacing(16)
        top=QHBoxLayout(); brand=QLabel("⚡ LIGHTNING SECURITY"); brand.setStyleSheet("font-size:23px;font-weight:800"); top.addWidget(brand); top.addStretch(); self.status=QLabel("CHECKING"); top.addWidget(self.status); layout.addLayout(top)
        hero=QFrame(); hero.setObjectName("panel"); hb=QVBoxLayout(hero); title=QLabel("Windows protection dashboard"); title.setStyleSheet("font-size:26px;font-weight:700"); hb.addWidget(title); hb.addWidget(QLabel("Works alongside Microsoft Defender.")); self.os=QLabel("Checking Windows…"); self.os.setObjectName("muted"); hb.addWidget(self.os); layout.addWidget(hero)
        cards=QHBoxLayout(); self.defcard=self.card("MICROSOFT DEFENDER"); self.fwcard=self.card("WINDOWS FIREWALL"); cards.addWidget(self.defcard); cards.addWidget(self.fwcard); layout.addLayout(cards)
        actions=QHBoxLayout(); b=QPushButton("Refresh status"); b.clicked.connect(self.refresh); actions.addWidget(b); b=QPushButton("Open Windows Security"); b.setObjectName("secondary"); b.clicked.connect(self.open_security); actions.addWidget(b); b=QPushButton("Scan a folder"); b.clicked.connect(self.scan_folder); actions.addWidget(b); layout.addLayout(actions)
        self.log=QTextEdit(); self.log.setReadOnly(True); self.log.setPlaceholderText("YARA scan findings appear here. Files are never automatically removed."); layout.addWidget(self.log,1)
        note=QLabel("Early-access build. Folder scanning needs a trusted YARA rules file. A clean scan does not guarantee a clean system."); note.setObjectName("muted"); note.setWordWrap(True); layout.addWidget(note); self.refresh()
    def card(self,name):
        f=QFrame(); f.setObjectName("panel"); l=QVBoxLayout(f); h=QLabel(name); h.setStyleSheet("color:#91a0bd;font-size:11px;font-weight:700"); v=QLabel("Checking…"); v.setStyleSheet("font-size:18px;font-weight:700"); l.addWidget(h); l.addWidget(v); f.value_label=v; return f
    def refresh(self):
        ok,msg=windows_supported(); self.os.setText(msg); self.status.setText("READY" if ok else "UNSUPPORTED"); self.worker=Worker(); self.worker.done.connect(self.update_status); self.worker.start()
    def update_status(self,a,b): self.defcard.value_label.setText(a); self.fwcard.value_label.setText(b)
    def open_security(self):
        import subprocess
        try: subprocess.Popen(["explorer.exe","windowsdefender:"])
        except OSError: QMessageBox.warning(self,"Unavailable","Could not open Windows Security.")
    def scan_folder(self):
        folder=QFileDialog.getExistingDirectory(self,"Choose folder to scan")
        if not folder: return
        rules,_=QFileDialog.getOpenFileName(self,"Choose trusted YARA rules","","YARA rules (*.yar *.yara)")
        if not rules: return
        try:
            from .scanner import scan_with_yara
            found=scan_with_yara(folder,rules); self.log.append(f"Scan complete: {len(found)} matching file(s).")
            for item in found: self.log.append("MATCH: "+item["path"]+" | "+", ".join(item["rules"]))
            if not found: self.log.append("No YARA matches. This does not prove the folder is clean.")
        except Exception as exc: QMessageBox.warning(self,"Scan unavailable",str(exc))
