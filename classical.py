"""Educational examples with fixed public parameters, never for secrets."""
from string import ascii_uppercase as ABC
IDS = {6,7,20,25,26,27,28,30,33,44,60,74,100,110,111,118,126,127,128,139,159,164}
S = ABC.replace('J','')
KEY = 'CIPHER'
K = [ABC.index(c) for c in KEY]


def sample(i):
    return b'ARCHIVESDATA'


def keyed(key):
    return ''.join(dict.fromkeys(key+S))


def transpose(text,order,dec):
    if dec:
        order = [order.index(j) for j in range(len(text))]
    return ''.join(text[j] for j in order)


def transform(i,t,dec):
    sign = -1 if dec else 1
    n = len(t)
    if i in (6,7,44,118,128,139):
        if i in (6,7):
            labels = 'ADFGVX' if i==6 else 'ADFGX'
            square = ABC+'0123456789' if i==6 else S
            w = len(labels)
            if not dec:
                t = ''.join(labels[square.index(c)//w]+labels[square.index(c)%w] for c in t)
            n = len(t)
        order = sorted(range(n),key=lambda j:KEY[j%6])
        if i==118:
            order = sorted(range(n),key=lambda j:(0,1,2,1)[j%4])
        if i==139:
            order = sorted(range(n),key=lambda j:j%4)
        if i==128:
            order = [0,1,2,3,7,11,10,9,8,4,5,6]
        t = transpose(t,order,dec)
        if dec and i in (6,7):
            return ''.join(square[labels.index(a)*w+labels.index(b)] for a,b in zip(t[::2],t[1::2]))
        return t
    if i==27:
        if dec:
            return ''.join(ABC[int(t[j:j+5].replace('A','0').replace('B','1'),2)] for j in range(0,n,5))
        return ''.join(format(ABC.index(c),'05b').replace('0','A').replace('1','B') for c in t)
    if i==127:
        return ''.join(chr(33+(ord(c)-33+47)%94) for c in t)
    if i==159:
        cube = ABC+'.'
        coords = [(j//9,j//3%3,j%3) for j in map(cube.index,t)]
        flat = [v for row in (coords if dec else zip(*coords)) for v in row]
        triples = zip(flat[:n],flat[n:2*n],flat[2*n:]) if dec else zip(flat[::3],flat[1::3],flat[2::3])
        return ''.join(cube[9*x+3*y+z] for x,y,z in triples)
    if i==30:
        coords = [divmod(S.index(c),5) for c in t]
        flat = [v for pair in (coords if dec else zip(*coords)) for v in pair]
        pairs = zip(flat[:n],flat[n:]) if dec else zip(flat[::2],flat[1::2])
        return ''.join(S[a*5+b] for a,b in pairs)
    if i==100:
        def number(c):
            a,b = divmod(S.index(c),5)
            return 11+10*a+b
        shifts = [number(c) for c in KEY]
        if dec:
            numbers = [int(t[j:j+3])-shifts[(j//3)%6] for j in range(0,n,3)]
            return ''.join(S[(x//10-1)*5+x%10-1] for x in numbers)
        return ''.join(f'{number(c)+shifts[j%6]:03}' for j,c in enumerate(t))
    if i==74:
        matrix = ((8,5,10),(21,8,21),(21,12,8)) if dec else ((6,24,1),(13,16,10),(20,17,15))
        return ''.join(ABC[sum(a*ABC.index(b) for a,b in zip(row,t[j:j+3]))%26]
                       for j in range(0,n,3) for row in matrix)
    if i in (60,110):
        result = ''
        u,v = keyed(KEY),keyed('SECRET')
        for a,b in zip(t[::2],t[1::2]):
            if i==60:
                x,y = (u,v) if dec else (S,S)
                r,c = divmod(x.index(a),5)
                s,d = divmod(y.index(b),5)
                x,y = (S,S) if dec else (u,v)
                result += x[5*r+d]+y[5*s+c]
            else:
                if a==b:
                    raise ValueError('Playfair requires prepared digraphs')
                r,c = divmod(u.index(a),5)
                s,d = divmod(u.index(b),5)
                if r==s:
                    c,d = (c+sign)%5,(d+sign)%5
                elif c==d:
                    r,s = (r+sign)%5,(s+sign)%5
                else:
                    c,d = d,c
                result += u[5*r+c]+u[5*s+d]
        return result
    out = ''
    for j,ch in enumerate(t):
        a,b = ABC.index(ch), K[j%6]
        if i==26 and j>=6:
            b = ABC.index((out if dec else t)[j-6])
        val = {20:21*(a-8) if dec else 5*a+8,25:25-a,26:a+sign*b,28:b-a,
               33:a+3*sign,111:13+(a+b//2)%13 if a<13 else (a-b//2)%13,
               126:a+13,164:a+sign*b}[i]
        out += ABC[val%26]
    return out


def encrypt(i,data):
    return transform(i,data.decode(),False).encode(),lambda x:transform(i,x.decode(),True).encode()

