"""Small educational instances, with deliberately tiny and public parameters.
These examples illustrate the algebra. Never use them for real messages.
"""
from itertools import combinations_with_replacement
from math import lcm,prod,gcd
from secrets import randbelow, SystemRandom
from Cryptodome.Util.number import getPrime

IDS = {42,88,92,98,99,102}


def chor(data):
    # GF(7^2) = GF(7)[t]/(t^2+1). Choose a primitive element by enumeration.
    def mul(a,b):
        x,y = a
        u,v = b
        return ((x*u-y*v)%7,(x*v+y*u)%7)
    for j in range(1,49):
        g = divmod(j,7)
        powers = [(1,0)]
        for _ in range(47):
            powers.append(mul(powers[-1],g))
        if len(set(powers))==48:
            break
    perm = SystemRandom().sample(range(7),7)
    offset = randbelow(48)
    pub = [(powers.index((a,1))+offset)%48 for a in perm]
    pairs = list(combinations_with_replacement(range(7),2))
    def encode(n):
        a,b = pairs[n]
        return (pub[a]+pub[b])%48
    def invert(c):
        real,imag = powers[(c-2*offset)%48]
        # Recover the two linear factors from x^2 + imag*x + real + 1.
        roots = [j for j,v in enumerate(perm) if (v*v-imag*v+real+1)%7==0]
        if len(roots)==1:
            roots *= 2
        return pairs.index(tuple(roots))
    blob = bytes(encode(v) for a in data for v in (a>>4,a&15))
    return blob,lambda x:bytes(16*invert(a)+invert(b) for a,b in zip(x[::2],x[1::2]))


def luc(data):
    p,q = getPrime(288),getPrime(288)
    while p==q:
        q = getPrime(288)
    n = p*q
    order = lcm(p-1,p+1,q-1,q+1)
    e = 65537
    while order%e==0:
        e += 2
    d = pow(e,-1,order)
    def V(m,j):
        a,b = 2,m
        for digit in bin(j)[2:]:
            z = (a*b-m)%n
            a,b = ((a*a-2)%n,z) if digit=='0' else (z,(b*b-2)%n)
        return a
    return V(int.from_bytes(data,'big'),e).to_bytes(72,'big'),lambda y:V(
        int.from_bytes(y,'big'),d).to_bytes(len(data),'big')


def naccache(data):
    # Original multiplicative knapsack, eight prime factors per symbol.
    primes = (2,3,5,7,11,13,17,19)
    p = getPrime(64)
    s = 3
    while gcd(s,p-1)!=1:
        s += 2
    pub = [pow(a,pow(s,-1,p-1),p) for a in primes]
    def enc(x):
        return (prod(a for i,a in enumerate(pub) if x>>i&1)%p).to_bytes(8,'big')
    def dec(y):
        h = pow(int.from_bytes(y,'big'),s,p)
        return sum(1<<i for i,a in enumerate(primes) if h%a==0)
    return b''.join(map(enc,data)),lambda x:bytes(dec(x[i:i+8]) for i in range(0,len(x),8))


def codes(i,data):
    # Hamming(7,4), weight-one errors. Index j has parity-check column j+1.
    perm = SystemRandom().sample(range(7),7)
    def shuffle(x):
        return sum(((x>>j)&1)<<p for j,p in enumerate(perm))
    def unshuffle(x):
        return sum(((x>>p)&1)<<j for j,p in enumerate(perm))
    def syndrome(x):
        s = 0
        for j in range(7):
            if (x>>j)&1:
                s ^= j+1
        return s
    if i==99:
        # The input alphabet contains the seven weight-one words.
        public = [syndrome(unshuffle(1<<j)) for j in range(7)]
        def enc(x):
            if x>=7:
                raise ValueError('Use symbols 0..6')
            v = public[x]
            return v^(v>>1)
        def dec(v):
            s = v^(v>>1)^(v>>2)
            return shuffle(1<<(s-1)).bit_length()-1
        return bytes(map(enc,data)),lambda x:bytes(map(dec,x))
    pos = (2,4,5,6)
    def gen(x):
        v = x^(x>>1)
        word = sum(((v>>j)&1)<<p for j,p in enumerate(pos))
        s = syndrome(word)
        return shuffle(word^(s&3)^((s&4)<<1))
    public = [gen(1<<j) for j in range(4)]
    def enc(x):
        word = 1<<randbelow(7)
        for j,v in enumerate(public):
            if x>>j&1:
                word ^= v
        return word
    def dec(y):
        word = unshuffle(y)
        word ^= 1<<(syndrome(word)-1)
        v = sum(((word>>p)&1)<<j for j,p in enumerate(pos))
        return v^(v>>1)^(v>>2)^(v>>3)
    return bytes(enc(v) for b in data for v in (b>>4,b&15)),lambda x:bytes(
        dec(a)*16+dec(b) for a,b in zip(x[::2],x[1::2]))


def ntru(data):
    # NTRUEncrypt over Z[x]/(x^11-1), p=3, q=128. f is 1 mod 3.
    def mul(a,b):
        return [sum(v*b[(j-k)%11] for k,v in enumerate(a))%128 for j in range(11)]
    one = [1]+[0]*10
    f = [1,3,-3]+[0]*8
    g = [1,0,-1]+[0]*8
    # Invert f modulo 2 by exhaustive search, then lift by Newton iteration.
    inv = next(v for j in range(2048) for v in [[(j>>k)&1 for k in range(11)]]
               if [x%2 for x in mul(f,v)]==one)
    for _ in range(3):
        inv = mul(inv,[2*a-b for a,b in zip(one,mul(f,inv))])
    if mul(f,inv)!=one:
        raise ArithmeticError
    h = [3*x%128 for x in mul(inv,g)]
    def enc(m):
        a,b = SystemRandom().sample(range(11),2)
        r = [int(j==a)-int(j==b) for j in range(11)]
        return bytes((v+((m>>j)&1))%128 for j,v in enumerate(mul(r,h)))
    def dec(x):
        a = [(v+64)%128-64 for v in mul(f,x)]
        return sum((v%3)<<j for j,v in enumerate(a))
    return b''.join(map(enc,data)),lambda x:bytes(dec(x[j:j+11]) for j in range(0,len(x),11))


def encrypt(i,data):
    if i in (92,99):
        return codes(i,data)
    return {42:chor,88:luc,98:naccache,102:ntru}[i](data)

