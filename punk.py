"""Python dispatch for selected Cryptopunk ES modules and KGCORE test frames."""
import json
import re
import subprocess
from pathlib import Path
from secrets import token_bytes

CHOICES = {2:'A51',3:'A52',4:'Kasumi',5:'Kasumi',43:'Clefia',56:'Enigma',58:'Feal',
           80:'Kasumi',81:'Khazad',89:'Magma',91:'Mars',97:'Misty',
           116:'Rabbit',133:'Safer',142:'Shark',155:'Square'}
IDS = set(CHOICES)
ROOT = Path(__file__).resolve().parent
JS = ROOT/'.lab'/'js'


def prepare(source):
    visited = set()
    def rewrite(path):
        out = JS/path.relative_to(source)
        if path in visited:
            return
        visited.add(path)
        out.parent.mkdir(exist_ok=True,parents=True)
        s = path.read_text(encoding='utf8')
        deps = []
        def replace(m):
            deps.append((path.parent/(m[2]+'.js')).resolve())
            return m[1]+m[2]+'.js'+m[3]
        s = re.sub(r"""(from\s+["'])(\.[^"']+)(["'])""",replace,s)
        out.write_text(s,encoding='utf8')
        for dep in deps:
            rewrite(dep)
    JS.mkdir(exist_ok=True,parents=True)
    (JS/'package.json').write_text('{"type":"module"}')
    for i in IDS:
        rewrite(next((source/'transforms').glob('*/'+filename(i)+'.js')))


def filename(i):
    return {2:'a5',3:'a5'}.get(i,CHOICES[i].lower())


def transform(i,msg,key,iv=b'',dec=False):
    args = ['node',str(ROOT/'bridge.mjs'),str(JS),filename(i),CHOICES[i],'Decrypt' if dec else 'Encrypt']
    def swap(data,width):
        return b''.join(data[j:j+width][::-1] for j in range(0,len(data),width))
    if i==89:
        key,msg = swap(key,4),swap(msg,8)
    payload = json.dumps([x.hex() for x in (msg,key,iv)])
    result = bytes.fromhex(subprocess.check_output(args,input=payload,text=True,timeout=20))
    return swap(result,8) if i==89 else result


def kgcore(key,count):
    # First 114 bits are the downlink block. Return 112 complete bits plus two high bits.
    key = key*2 if len(key)==8 else key
    def block(x,k):
        return int.from_bytes(transform(80,x.to_bytes(8,'big'),k),'big')
    a = block((count<<32)|(15<<16),bytes(x^85 for x in key))
    b = block(a,key)
    z = b.to_bytes(8,'big')+block(a^1^b,key).to_bytes(8,'big')
    return z[:14]+bytes([z[14]&192])


def encrypt(i,data):
    key = token_bytes({2:8,3:8,4:8,89:32}.get(i,16))
    iv = token_bytes(3 if i in (2,3) else 8)
    if i in (4,5):
        if len(data)>14:
            raise ValueError('Single downlink fixture, at most 112 bits')
        count = int.from_bytes(iv[:3],'big') & 0x3fffff
        def run(x):
            return bytes(a^b for a,b in zip(x,kgcore(key,count)))
        return run(data),run
    return transform(i,data,key,iv),lambda x:transform(i,x,key,iv,True)

