"""Short educational cases. See README for specification sources and evidence limits."""
import hmac
import struct
from functools import reduce
from operator import xor
from secrets import token_bytes

IDS = {94,107,135}
M = 0xffffffff


def rol(a,b):
    return ((a<<b)|(a>>(32-b)))&M


def half(z,k0,k1):
    a,b,c,d,e = z
    a,d = (a+(d^k0))&M,rol(d,15)
    b,e = (b+e)&M,rol(e,25)
    c,a = c^a,rol(a,9)
    d,b = d^b,rol(b,10)
    e,c = (e+c)&M,rol(c,17)
    a,d = a^((d+k1)&M),rol(d,30)
    b,e = b^e,rol(e,13)
    c,a = (c+a)&M,rol(a,20)
    d,b = (d+b)&M,rol(b,11)
    e,c = e^c,rol(c,5)
    return [a,b,c,d,e]


def phelix(data,key,nonce,dec=False):
    """No associated data, full 128-bit tag, little-endian words."""
    if len(key)>32 or len(nonce)!=16 or (dec and len(data)<16):
        raise ValueError
    msg = data[:-16] if dec else data
    k = list(struct.unpack('<8I',key.ljust(32,b'\0')))
    for _ in range(8):
        r = half(half(k[:4]+[64+len(key)],0,0),0,0)
        k = [a^b for a,b in zip(r,k[4:])] + k[:4]
    n = list(struct.unpack('<4I',nonce))
    n += [(j-v)&M for j,v in enumerate(n)]
    z = [k[j+3]^n[j] for j in range(4)]+[k[7]]
    # The reference output uses word 4 after the block four steps earlier.
    history = [0]*3
    count = (len(msg)+3)//4
    out,tag = bytearray(),bytearray()
    for i in range(-8,count+12):
        if i==count:
            z[0] ^= 0x912d94f1
        extra = {1:4*len(key),3:(i+8)>>31}.get(i%4,0)
        y = half(z,0,k[i%8])
        stream = struct.pack('<I',(y[4]+history[i%3])&M)
        history[i%3] = z[4]
        word = 0
        if 0<=i<count:
            src = msg[i*4:i*4+4]
            dst = bytes(a^b for a,b in zip(src,stream))
            out.extend(dst)
            word = int.from_bytes(dst if dec else src,'little')
        elif i>=count:
            word = len(msg)%4
            if i>=count+8:
                tag.extend(bytes([stream[0]^word])+stream[1:])
        z = half(y,word,(k[(i+4)%8]+n[i%8]+extra+i+8)&M)
    if dec and not hmac.compare_digest(tag,data[-16:]):
        raise ValueError('Phelix tag')
    return bytes(out if dec else out+tag)


def mickey(data,key,iv):
    """MICKEY 2.0 with 100-bit registers. Input bits are MSB first."""
    if len(key)!=10 or len(iv)>10:
        raise ValueError
    mask = (1<<100)-1
    taps = 0x3df87818fb55466601279327b
    comp0,comp1 = 0x6057ebfea7942a8096aa97a30,0x191c23dd7e3a21d63dd629e9a
    fb = (0x19cec5802af4a93819ffa7faf,0x840fbc52b4911b0634c8cb877)
    r = s = 0
    def clock(bit,mix):
        nonlocal r,s
        result = (r^s)&1
        cr,cs = ((s>>34)^(r>>67))&1,((s>>67)^(r>>33))&1
        fr = (r>>99)^bit^((s>>50)&mix)
        fs = (s>>99)^bit
        r = ((r<<1)^(r if cr else 0)^(taps if fr else 0))&mask
        nonlinear = (s^comp0)&((s>>1)^comp1)&((1<<99)-2)
        s = ((s<<1)^nonlinear^(fb[cs] if fs else 0))&mask
        return result
    for x in iv+key:
        for j in reversed(range(8)):
            clock((x>>j)&1,1)
    for _ in range(100):
        clock(0,1)
    return bytes(v^sum(clock(0,0)<<j for j in reversed(range(8))) for v in data)


# SAFER++ 128-bit linear transformation (row-vector convention).
MAT = [list(map(int,x)) for x in ["1211111142221121","2111112111112422","2242211112111111","1111121111212111","4222112111111211","1121211124221111","1111121122422111","1211111121111121","1121422212111111","1111242211212111","1211111121112242","2111112111111211","1111121111214222","2422111121111121","2111224211111211","1121211112111111"]]
EXP = [pow(45,i,257)&255 for i in range(256)]
LOG = [EXP.index(i) for i in range(256)]


def inverse(matrix):
    rows = [a+[int(i==j) for j in range(16)] for i,a in enumerate(matrix)]
    for i in range(16):
        p = next(j for j in range(i,16) if rows[j][i]&1)
        rows[i],rows[p] = rows[p],rows[i]
        u = pow(rows[i][i],-1,256)
        rows[i] = [x*u%256 for x in rows[i]]
        for j in range(16):
            if j!=i:
                rows[j] = [(a-b*rows[j][i])%256 for a,b in zip(rows[j],rows[i])]
    return [row[16:] for row in rows]


INV = inverse(MAT)


def saferpp(data,key,dec=False):
    if len(data)%16 or len(key)!=16:
        raise ValueError
    master = list(key)+[reduce(xor,key)]
    keys = [list(key)]
    for r in range(1,15):
        master = [((x<<3)|(x>>5))&255 for x in master]
        keys.append([(master[(r+j)%17]+EXP[EXP[(17*(r+1)+j+1)%256]])%256 for j in range(16)])
    def mix(x,k,first):
        return [(a^b) if ((j%4 in (0,3))==first) else (a+(-b if dec else b))%256
                for j,(a,b) in enumerate(zip(x,k))]
    def diffuse(x):
        return [sum(a*b for a,b in zip(x,col))%256 for col in zip(*(INV if dec else MAT))]
    out = bytearray()
    for pos in range(0,len(data),16):
        x = data[pos:pos+16]
        if dec:
            x = mix(x,keys[-1],True)
        for j in (reversed(range(7)) if dec else range(7)):
            x = mix(diffuse(x),keys[2*j+1],False) if dec else mix(x,keys[2*j],True)
            x = [(EXP if (h%4 in (0,3))!=dec else LOG)[v] for h,v in enumerate(x)]
            x = mix(x,keys[2*j],True) if dec else diffuse(mix(x,keys[2*j+1],False))
        out.extend(x if dec else mix(x,keys[-1],True))
    return bytes(out)


def encrypt(i,data):
    key = token_bytes({94:10,107:32,135:16}[i])
    iv = token_bytes(10 if i==94 else 16)
    def run(x,dec):
        if i==94:
            return mickey(x,key,iv)
        if i==107:
            return phelix(x,key,iv,dec)
        return saferpp(x,key,dec)
    return run(data,False),lambda x:run(x,True)

