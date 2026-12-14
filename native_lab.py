"""Bindings to pinned research implementations, limited to short synthetic cases."""
import ctypes as c
import struct
from secrets import token_bytes
from build_lab import CACHE, FELICS, STREAM, IDS

KEY = {48:32,57:10,63:16,82:8,84:10,86:10,109:10,123:10,137:32,144:48,161:10}
NONCE = {48:15,57:10,59:13,69:12,70:12,79:8,90:8,158:12}
AEAD = {48:'crypto_aead',50:'drygascon128k16_aead',59:'forkae_paef_128_288_aead',
        70:'crypto_aead',79:'crypto_aead',137:'saturnin_aead',145:'skinny_aead_m1',158:'tiny_jambu_128_aead'}
TAG = {70:8,79:8,137:32,158:8}
BUF = c.create_string_buffer


def process(i,data,key,iv,dec=False):
    size = len(data)
    if i not in IDS or not 0<size<=96 or len(key)!=KEY.get(i,16) or len(iv)!=NONCE.get(i,16):
        raise ValueError('Invalid fixture')
    lib = c.CDLL(str(CACHE/f'{i}.dll'))
    ks,aux,out = BUF(8192),BUF(8192),BUF(512)
    k,v,src = BUF(key,128),BUF(iv,128),BUF(data,512)
    op = 'decrypt' if dec else 'encrypt'
    if i in AEAD:
        expected = size + (-1 if dec else 1)*TAG.get(i,16)
        if expected<=0:
            raise ValueError
        n = c.c_ulonglong()
        func = getattr(lib,AEAD[i]+'_'+op)
        length = c.c_ulonglong
        args = (src,length(size),BUF(16),length(0))
        status = (func(out,c.byref(n),None,*args,v,k) if dec
                  else func(out,c.byref(n),*args,None,v,k))
        # The pinned JAMBU v2 reference returns 1 on successful verification.
        if status != int(i==79 and dec) or n.value!=expected:
            raise ValueError(f'AEAD {i} status={status} length={n.value} expected={expected}')
        return out.raw[:expected]
    if i in STREAM:
        lib.apply(k,v,src,out,size,int(dec))
        return out.raw[:size]
    if i in (69,150,151,152):
        if i==69:
            v[0] = iv[0]&127
            c.c_ubyte.in_dll(lib,'auth_mode').value=0
            lib.init_grain(ks,k,v)
            init = c.c_ubyte.in_dll(lib,'init_rounds')
            lib.next_z.restype = c.c_ubyte
            init.value=1
            for _ in range(256):
                lib.next_z(ks)
            init.value=0
            stream = bytes(sum(lib.next_z(ks)<<(7-j) for j in range(8)) for _ in data)
        elif i==152:
            lib.Initialize(BUF(struct.pack('<4I',*struct.unpack('>4I',key))),BUF(struct.pack('<4I',*struct.unpack('>4I',iv))))
            lib.GenerateKeystream((size+3)//4,out)
            stream = b''.join(out.raw[j:j+4][::-1] for j in range(0,size,4))[:size]
        else:
            words = struct.unpack('>4I',iv)
            lib.snow_loadkey(k,128,*((32,*words[:2]) if i==150 else words))
            lib.snow_keystream.restype = c.c_uint32
            stream = b''.join(lib.snow_keystream().to_bytes(4,'big') for _ in range((size+3)//4))
        return bytes(x^y for x,y in zip(data,stream))
    width = 16 if i in (62,77,134,144) else 8
    if size%width:
        raise ValueError('Full blocks required')
    answer = bytearray()
    for offset in range(0,size,width):
        chunk = data[offset:offset+width]
        block = BUF(chunk,128)
        if i in FELICS:
            lib.RunEncryptionKeySchedule(k,ks)
            getattr(lib,op.title())(block,ks)
            answer.extend(block.raw[:width])
            continue
        if i in (62,63,144):
            name = {62:'gift128b',63:'gift64n',144:'skinny_128_384'}[i]
            getattr(lib,name+'_init')(ks,k)
            getattr(lib,name+'_'+op)(ks,out,block)
        elif i==77:
            if hasattr(lib,'nxt128_init_tables'):
                lib.nxt128_init_tables()
            lib.nxt128_ks(ks,k,128)
            getattr(lib,'nxt128_'+op)(ks,block,out)
        elif i==82:
            getattr(lib,'klein64_'+op+'_rounds')(block,k,12,out)
        elif i==90:
            if not lib.mantis_set_key(ks,k,16,8,int(not dec)) or not lib.mantis_set_tweak(ks,v,8):
                raise ValueError('Mantis parameters')
            lib.mantis_ecb_crypt(out,block,ks)
        elif i==96:
            state = BUF(bytes(int(x,16) for x in chunk.hex()),32)
            whitening = BUF(32)
            lib.keyGen(ks,whitening,k)
            lib.keyGenInv(aux,ks)
            if dec:
                lib.demidori(out,state,whitening,aux)
            else:
                lib.midori(out,state,whitening,ks)
            answer.extend(bytes.fromhex(''.join(format(b,'x') for b in out.raw[:16])))
            continue
        elif i==134:
            if lib.saferp_setup(k,16,0,ks) or getattr(lib,'saferp_ecb_'+op)(block,out,ks):
                raise ValueError('SAFER+')
        else:
            raise NotImplementedError(i)
        answer.extend(out.raw[:width])
    return bytes(answer)


def encrypt(i,data):
    key,iv = token_bytes(KEY.get(i,16)),token_bytes(NONCE.get(i,16))
    return process(i,data,key,iv),lambda x:process(i,x,key,iv,True)




