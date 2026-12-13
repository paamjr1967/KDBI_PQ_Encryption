"""Educational PRESENT-80, SIMON32/64, SPECK32/64, XXTEA and Trivium."""
from secrets import token_bytes
import struct

IDS = {112,143,154,160,171}


def rol(x,n):
    n %= 16
    return ((x<<n)|(x>>(16-n))) & 65535


def small(i, key, data, dec):
    words = list(struct.unpack('>4H',key))[::-1]
    if i==143:
        z = '11111010001001010110000111001101111101000100101011000011100110'
        for t in range(28):
            v = rol(words[-1],-3)^words[-3]
            words.append(65532^int(z[t])^words[t]^v^rol(v,-1))
    else:
        l = words[1:]
        words = words[:1]
        for t in range(21):
            l.append(((rol(l[t],-7)+words[t])&65535)^t)
            words.append(rol(words[t],2)^l[-1])
    result = bytearray()
    for x,y in struct.iter_unpack('>HH',data):
        for k in (words[::-1] if dec else words):
            if i==143:
                if dec:
                    x,y = y,x
                x,y = y^(rol(x,1)&rol(x,8))^rol(x,2)^k,x
                if dec:
                    x,y = y,x
            elif dec:
                y = rol(x^y,-2)
                x = rol(((x^k)-y)&65535,7)
            else:
                x = ((rol(x,-7)+y)&65535)^k
                y = rol(y,2)^x
        result.extend(struct.pack('>HH',x,y))
    return bytes(result)


def present(key,data,dec):
    box = [12,5,6,11,9,0,10,13,3,14,15,8,4,7,1,2]
    reg = int.from_bytes(key,'big')
    keys = []
    for r in range(1,33):
        keys.append(reg>>16)
        reg = ((reg<<61)|(reg>>19)) & ((1<<80)-1)
        reg = ((box[reg>>76]<<76)|(reg&((1<<76)-1)))^(r<<15)
    if dec:
        box = [box.index(i) for i in range(16)]
    def sub(x):
        return sum(box[(x>>j)&15]<<j for j in range(0,64,4))
    def perm(x):
        return (x&(1<<63)) | sum(((x>>j)&1)<<((j*(4 if dec else 16))%63) for j in range(63))
    result = bytearray()
    for (x,) in struct.iter_unpack('>Q',data):
        if dec:
            x ^= keys[-1]
            for k in reversed(keys[:-1]):
                x = sub(perm(x))^k
        else:
            for k in keys[:-1]:
                x = perm(sub(x^k))
            x ^= keys[-1]
        result.extend(struct.pack('>Q',x))
    return bytes(result)


def xxtea(key,data,dec):
    k = struct.unpack('<4I',key)
    n = len(data)//4
    if n<2:
        raise ValueError
    v = list(struct.unpack('<%dI'%n,data))
    rounds = 6+52//n
    for r in (range(rounds,0,-1) if dec else range(1,rounds+1)):
        total = r*0x9e3779b9 & 0xffffffff
        for p in (reversed(range(n)) if dec else range(n)):
            z,y = v[p-1],v[(p+1)%n]
            mx = ((z>>5^y<<2)+(y>>3^z<<4))^((total^y)+(k[(p&3)^(total>>2&3)]^z))
            v[p] = (v[p]+(-mx if dec else mx))&0xffffffff
    return struct.pack('<%dI'%n,*v)


def trivium(key,iv,data):
    def bits(v):
        return [int(b) for x in v for b in format(x,'08b')]
    s = bits(key)+[0]*13+bits(iv)+[0]*112+[1]*3
    out = bytearray(data)
    for j in range(-1152,len(data)*8):
        a,b,c = s[65]^s[92],s[161]^s[176],s[242]^s[287]
        if j>=0:
            out[j//8] ^= (a^b^c)<<(j%8)
        a ^= (s[90]&s[91])^s[170]
        b ^= (s[174]&s[175])^s[263]
        c ^= (s[285]&s[286])^s[68]
        s = [c]+s[:92]+[a]+s[93:176]+[b]+s[177:287]
    return bytes(out)


def encrypt(i,data):
    key = token_bytes({112:10,160:10,171:16}.get(i,8))
    iv = token_bytes(10)
    def run(x,dec):
        if i==160:
            return trivium(key,iv,x)
        if i==112:
            return present(key,x,dec)
        if i==171:
            return xxtea(key,x,dec)
        return small(i,key,x,dec)
    return run(data,False), lambda x:run(x,True)

