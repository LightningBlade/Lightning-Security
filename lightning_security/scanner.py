"""Optional YARA scanner. It never changes scanned files."""
from pathlib import Path
def scan_with_yara(target,rules_path,max_files=10000):
    try: import yara
    except ImportError as exc: raise RuntimeError("YARA is not installed.") from exc
    rules_file=Path(rules_path)
    if not rules_file.is_file(): raise FileNotFoundError("Choose a valid YARA rules file.")
    rules=yara.compile(filepath=str(rules_file)); path=Path(target)
    if not path.exists(): raise FileNotFoundError(str(path))
    candidates=[path] if path.is_file() else (p for p in path.rglob("*") if p.is_file())
    matches=[]
    for i,item in enumerate(candidates):
        if i>=max_files: break
        try:
            found=rules.match(str(item),timeout=5)
            if found: matches.append({"path":str(item),"rules":[m.rule for m in found]})
        except (OSError,yara.TimeoutError): continue
    return matches
