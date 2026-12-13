"""Optional Bouncy Castle laboratory adapters via JPype. No production interface."""
import os
from pathlib import Path
from secrets import token_bytes
import hashlib
import jpype as j

SHA = '82cf3a2af766c3bc874f6d36b9f20a8b99a8f09762dc776e8a227a45d8daaafb'
BLOCK = {1:'DESede', 8:'AES', 10:'AES', 11:'AES', 21:'ARIA', 31:'Blowfish',
         34:'Camellia', 35:'CAST5', 36:'CAST6', 49:'DES', 66:'GOST28147',
         76:'IDEA', 83:'GOST3412_2015', 85:'LEA', 101:'Noekeon', 119:'RC2',
         121:'RC532', 122:'RC6', 124:'Rijndael', 140:'SEED', 141:'Serpent',
         146:'Skipjack', 147:'SM4', 156:'TEA', 157:'Threefish', 162:'Twofish', 169:'XTEA'}
STREAM = {38:('ChaCha',8),39:('ChaCha7539',12),41:('ChaCha',8),67:('Grainv1',8),
          68:('Grain128',12),71:('HC128',16),72:('HC256',32),120:('RC4',0),
          136:('Salsa20',8),165:('VMPC',16),168:('XSalsa20',24),172:('Zuc128',16)}
AE = {22:('Ascon','ascon128'),23:('Ascon','ascon128a'),24:('AsconAEAD128',None),
      54:('Elephant','elephant200'),64:('GiftCofb',None),
      78:('ISAP','ISAP_A_128A'),108:('PhotonBeetle','pb128'),125:('Romulus','RomulusN'),
      138:('Sparkle','SCHWAEMM256_128'),167:('Xoodyak',None)}
IDS = set(BLOCK) | set(STREAM) | set(AE) | {148,149}
KEYLEN = {1:24,10:24,11:32,36:32,38:32,39:32,41:32,49:8,66:32,67:10,
          72:32,83:32,136:32,146:10,157:32,168:32}


def adapter(i, data):
    if not j.isJVMStarted():
        jar = Path(os.environ['BC_JAR']).resolve()
        if hashlib.sha256(jar.read_bytes()).hexdigest() != SHA:
            raise ValueError('Expected bcprov-jdk18on 1.83')
        j.startJVM(classpath=[str(jar)])
    bc = j.JPackage('org').bouncycastle.crypto
    e, p = bc.engines, bc.params
    key = token_bytes(KEYLEN.get(i,16))
    iv = token_bytes(32)
    def run(enc, src):
        param = p.KeyParameter(key)
        if i in BLOCK:
            engine = getattr(e,BLOCK[i]+'Engine')(*([256] if i==157 else []))
            if i == 121:
                param = p.RC5Parameters(key,12)
            engine.init(enc, param)
            size = engine.getBlockSize()
            if len(src) % size:
                raise ValueError('Whole blocks only')
            buf = j.JByte[len(src)]
            for offset in range(0,len(src),size):
                engine.processBlock(src, offset, buf, offset)
            return bytes(buf)
        if i in STREAM:
            name, width = STREAM[i]
            engine = getattr(e,name+'Engine')(*({38:[12],41:[8]}.get(i,[])))
            if width:
                param = p.ParametersWithIV(param,iv[:width])
            engine.init(enc,param)
            buf = j.JByte[len(src)]
            engine.processBytes(src,0,len(src),buf,0)
            return bytes(buf)
        if i in AE:
            name, variant = AE[i]
            klass = getattr(e,name if i==24 else name+'Engine')
            args = []
            if variant:
                enum = getattr(klass,'IsapType' if i==78 else name+'Parameters')
                args = [getattr(enum,variant)]
            engine = klass(*args)
            param = p.ParametersWithIV(param,iv[:engine.getIVBytesSize()])
        else:
            engine = (bc.modes.CCMBlockCipher if i==148 else bc.modes.GCMBlockCipher)(e.SM4Engine())
            param = p.AEADParameters(param,128,iv[:12])
        engine.init(enc,param)
        buf = j.JByte[engine.getOutputSize(len(src))]
        used = engine.processBytes(src,0,len(src),buf,0)
        used += engine.doFinal(buf,used)
        return bytes(buf)[:used]
    return run(True,data), lambda src: run(False,src)

