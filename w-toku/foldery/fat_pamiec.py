"""On FAT: does the scanner's own cache hide a virus written into a file whose date was put back?   fat_pamiec.py TREE"""
import os, pathlib, shutil, sys, tempfile
tree = sys.argv[1]; sys.path.insert(0, tree)
real = os.stat
class OnAStick:                                     # what Linux >= 5.19 says about a file on FAT: ctime is mtime
    def __init__(self, info): self._info = info
    def __getattr__(self, name): return getattr(self._info, name.replace("ctime", "mtime"))
    def __getitem__(self, at): return self._info[at]
if "fat" in sys.argv: os.stat = lambda path, **how: OnAStick(real(path, **how))
from aegis.config import Config
from aegis.core.scanner import Scanner
from aegis.core.signatures import SignatureDB
from aegis.intel.baseline import ensure_baseline
E = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + b"$H+H*"
b = pathlib.Path(tempfile.mkdtemp(prefix="fat_"))
cfg = Config(data_dir=b / "dane"); cfg.ensure_dirs(); db = SignatureDB(b / "dane" / "s.db"); ensure_baseline(db)
scanner = Scanner(db, cfg); f = b / "lista.com"
f.write_bytes(b"x" * len(E)); first = scanner.scan_file(f); s = real(f)
f.write_bytes(E); os.utime(f, ns=(s.st_atime_ns, s.st_mtime_ns)); second = scanner.scan_file(f)
print(f"  {'FAT' if 'fat' in sys.argv else 'zwykly dysk'}: przed {first.is_threat}, z wirusem {second.is_threat}")
shutil.rmtree(b)
