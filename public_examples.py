"""Small mathematical fixtures only. Never use these parameters for security."""
import math
from secrets import randbelow
from Cryptodome.Util.number import getPrime
from Cryptodome.PublicKey import ECC
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization as ser, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from secrets import token_bytes
import kdbi

IDS = {29,32,46,47,52,53,55,65,93,104,106,117}


def prime():
    while True:
        x = getPrime(192)
        if x%4==3:
            return x


def unit(n):
    while True:
        v = 1+randbelow(n-1)
        if math.gcd(v,n)==1:
            return v


def encode(*nums):
    return b''.join(x.to_bytes(144,'big') for x in nums)


def decode(data):
    return [int.from_bytes(data[j:j+144],'big') for j in range(0,len(data),144)]


def encrypt(i,data):
    if len(data)!=32:
        raise ValueError('Fixture uses 32 bytes')
    m = int.from_bytes(data,'big')
    def raw(x):
        return x.to_bytes(32,'big')
    if i==53:
        sk,ep = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
        def aead(private,public):
            shared = private.exchange(ec.ECDH(),public)
            key = HKDF(hashes.SHA256(),32,None,b'lab ECIES').derive(shared)
            return AESGCM(key)
        point = ep.public_key().public_bytes(ser.Encoding.X962,ser.PublicFormat.CompressedPoint)
        iv = token_bytes(12)
        def decrypt(blob):
            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),blob[:33])
            return aead(sk,pk).decrypt(blob[33:45],blob[45:],blob[:33])
        return point+iv+aead(ep,sk.public_key()).encrypt(iv,data,point),decrypt
    if i==52:
        sk,ep = [ECC.generate(curve='P-256') for _ in range(2)]
        g = ECC.construct(curve='P-256',d=1).pointQ
        points = {(int(pt.x),int(pt.y)):j for j in range(256) for pt in [g*(j+1)]}
        def write(pt):
            return raw(int(pt.x))+raw(int(pt.y))
        shift = sk.pointQ*ep.d
        def decrypt(blob):
            def point(offset):
                return ECC.EccPoint(int.from_bytes(blob[offset:offset+32],'big'),
                                    int.from_bytes(blob[offset+32:offset+64],'big'),curve='P-256')
            mask = -(point(0)*sk.d)
            return bytes(points[int(pt.x),int(pt.y)] for j in range(64,len(blob),64) for pt in [point(j)+mask])
        return write(ep.pointQ)+b''.join(write(g*(x+1)+shift) for x in data),decrypt
    if i==93:
        weights = [(1<<j)*3 for j in range(8)]
        modulus,factor = 881,37
        pub = [w*factor%modulus for w in weights]
        return encode(*(sum(pub[j] for j in range(8) if x>>j&1) for x in data)),lambda b:bytes(
            (x*pow(factor,-1,modulus)%modulus)//3 for x in decode(b))
    if i in (46,55):
        p = 2**521-1
        g,h = 5,7
        x,y,z,w,t,r = [unit(p-1) for _ in range(6)]
        a,b = pow(g,r,p),pow(h,r,p)
        msg = (m+1)*pow(pow(g,t,p),r,p)%p
        if i==55:
            def dec(blob):
                u,v = decode(blob)
                return raw(v*pow(u,-t,p)%p-1)
            return encode(a,msg),dec
        def hash3(*args):
            return int.from_bytes(kdbi.digest(encode(*args)),'big')
        alpha = hash3(a,b,msg)
        c,d = pow(g,x,p)*pow(h,y,p)%p,pow(g,z,p)*pow(h,w,p)%p
        tag = pow(c,r,p)*pow(d,r*alpha,p)%p
        def dec(blob):
            u,v,e,f = decode(blob)
            j = hash3(u,v,e)
            if pow(u,x+j*z,p)*pow(v,y+j*w,p)%p!=f:
                raise ValueError
            return raw(e*pow(u,-t,p)%p-1)
        return encode(a,b,msg,tag),dec
    p,q = prime(),prime()
    while p==q:
        q = prime()
    if i==29:
        while (p-1)%3 or (p-1)%9==0:
            p = prime()
        while (q-1)%3==0:
            q = prime()
        n = p*q
        exp = (p-1)*(q-1)//3
        y = unit(n)
        while pow(y,exp,n)==1:
            y = unit(n)
        lookup = {pow(y,j*exp,n):j for j in range(3)}
        vals = [m//3**j%3 for j in range(162)]
        return encode(*(pow(y,x,n)*pow(unit(n),3,n)%n for x in vals)),lambda b:raw(
            sum(lookup[pow(x,exp,n)]*3**j for j,x in enumerate(decode(b))))
    n = p*q
    def crt(a,b):
        return (a+(b-a)*p*pow(p,-1,q))%n
    if i==117:
        msg = m*2**64+int.from_bytes(kdbi.digest(data)[:8],'big')
        def dec(blob):
            c = decode(blob)[0]
            a,b = pow(c,(p+1)//4,p),pow(c,(q+1)//4,q)
            for u in (a,-a):
                for v in (b,-b):
                    x = crt(u,v)
                    if x<2**320 and kdbi.digest(raw(x>>64))[:8]==x.to_bytes(40,'big')[-8:]:
                        return raw(x>>64)
            raise ValueError
        return encode(msg*msg%n),dec
    if i==65:
        return encode(*(pow(unit(n),2,n)*(-1 if m>>j&1 else 1)%n for j in range(256))),lambda b:raw(
            sum((pow(x,(p-1)//2,p)!=1)<<j for j,x in enumerate(decode(b))))
    if i==32:
        def run(seed,value):
            for j in range(256):
                seed = seed*seed%n
                value ^= (seed&1)<<j
            return seed*seed%n,value
        def dec(blob):
            last,c = decode(blob)
            def root(a):
                return pow(last,pow((a+1)//4,257,a-1),a)
            return raw(run(crt(root(p),root(q)),c)[1])
        return encode(*run(pow(unit(n),2,n),m)),dec
    if i==104:
        p,q = getPrime(320),getPrime(320)
        n = p*p*q
        def log(x):
            return (pow(x,p-1,p*p)-1)//p
        g = unit(n)
        while not log(g):
            g = unit(n)
        c = pow(g,m,n)*pow(pow(g,n,n),unit(n),n)%n
        return encode(c),lambda b:raw(log(decode(b)[0])*pow(log(g),-1,p)%p)
    s = 2 if i==47 else 1
    lam = math.lcm(p-1,q-1)
    mod = n**(s+1)
    c = pow(1+n,m,mod)*pow(unit(n),n**s,mod)%mod
    def dec(blob):
        a = (pow(decode(blob)[0],lam,mod)-1)//n
        r = a%n
        if s==2:
            a -= n*(r*(r-1)//2)
        return raw(a*pow(lam,-1,n**s)%(n**s))
    return encode(c),dec

