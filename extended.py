"""Dispatch the sixty additional educational profiles."""
from secrets import token_bytes
import sys
import algebra
import historical
import native_lab
import punk
from build_lab import CACHE, EXT

EXTERNAL_PY = {18,45,115}
IDS = algebra.IDS | historical.IDS | native_lab.IDS | punk.IDS | EXTERNAL_PY


def ready():
    if not (CACHE/'qarma.py').is_file():
        raise SystemExit('Run python build_lab.py to prepare the full laboratory.')
    for path in (CACHE,EXT/'miscreant.py',EXT/'craft-cipher'):
        if str(path) not in sys.path:
            sys.path.append(str(path))


def sample(i):
    if i in (4,5):
        return bytes(range(14))
    if i==56:
        return b'ARCHIVESDATA'
    if i==99:
        return bytes(range(7))
    return bytes(range(32))


def pycase(i,msg,key,iv,dec=False):
    ready()
    if i==18:
        from miscreant.aes.siv import SIV
        from miscreant.mac.pmac import PMAC
        engine = SIV(key,mac=PMAC)
        return engine.open(msg,[iv]) if dec else engine.seal(msg,[iv])
    if len(msg)%8:
        raise ValueError('Whole blocks only')
    if i==45:
        import craft
        fun = craft.decrypt if dec else craft.encrypt
        return b''.join(fun(msg[j:j+8],key,iv) for j in range(0,len(msg),8))
    if i==115:
        from qarma import qarma64
        return b''.join(bytes.fromhex(qarma64(msg[j:j+8].hex(),iv.hex(),key.hex(),not dec))
                        for j in range(0,len(msg),8))
    raise NotImplementedError(i)


def encrypt(i,data):
    for module in (algebra,historical,native_lab,punk):
        if i in module.IDS:
            return module.encrypt(i,data)
    key = token_bytes(32 if i==18 else 16)
    iv = token_bytes(8)
    return pycase(i,data,key,iv),lambda x:pycase(i,x,key,iv,True)

