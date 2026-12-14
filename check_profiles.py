"""Additional checks. Run after build_lab.py. No production or secret inputs."""
import csv
import json
from pathlib import Path
import lab
import extended as e
import historical as h
import native_lab as n
import punk


def vector(v):
    i = v['id']
    k,iv,p,c = (bytes.fromhex(v[name]) for name in ('key','iv','plaintext','ciphertext'))
    if i in (4,5):
        if punk.kgcore(k,int.from_bytes(iv,'big'))!=c:
            raise AssertionError(i)
        return
    def run(x,dec):
        if i in e.EXTERNAL_PY:
            return e.pycase(i,x,k,iv,dec)
        if i in punk.IDS:
            return punk.transform(i,x,k,iv,dec)
        if i==107:
            return h.phelix(x,k,iv,dec)
        return n.process(i,x,k,iv or bytes(16),dec)
    result = run(p,False)
    if result!=c or run(c,True)!=p:
        raise AssertionError((i,v['source'],result.hex(),c.hex()))


def check():
    e.ready()
    path = Path(__file__).resolve().parent
    vectors = json.loads((path/'vectors.json').read_text())
    with (path/'profiles.csv').open(encoding='utf8') as f:
        ids = [int(x['id']) for x in csv.DictReader(f)]
    if ids!=list(range(1,173)) or set(ids)!=lab.IDS or e.IDS & lab.BASE_IDS or len(e.IDS)!=60:
        raise AssertionError('Registry mismatch')
    for v in vectors:
        vector(v)
    print(len(vectors),'vectors passed on',len({v['id'] for v in vectors}),'profiles')
    for i in sorted(e.IDS):
        msg = e.sample(i)
        a,fa = lab.encrypt(i,msg)
        b,fb = lab.encrypt(i,msg)
        if fa(a)!=msg or fb(b)!=msg:
            raise AssertionError(i)
        if i not in (56,99) and a==b:
            raise AssertionError(('Repeated output',i))
    print('60 paired recovery checks passed')
    for i in (42,88,92,98,99,102):
        message = bytes(range(7 if i==99 else 32 if i==88 else 256))
        blob,fn = lab.encrypt(i,message)
        if fn(blob)!=message:
            raise AssertionError(('algebra',i))
    print('6 algebra checks passed')
    protected = set(n.AEAD)|{18,107}
    for i in sorted(protected):
        c,dec = lab.encrypt(i,e.sample(i))
        for offset in (0,-1):
            bad = bytearray(c)
            bad[offset] ^= 1
            try:
                dec(bytes(bad))
            except Exception as exc:
                if isinstance(exc,ValueError) or type(exc).__name__=='IntegrityError':
                    continue
                raise
            raise AssertionError(('Unexpected acceptance',i))
    print(2*len(protected),'altered authenticated objects rejected')


if __name__=='__main__':
    check()

