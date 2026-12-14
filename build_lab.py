"""Build the optional Windows x64 laboratory. Sources remain outside version control."""
import subprocess
import concurrent.futures
from pathlib import Path
import punk

ROOT = Path(__file__).resolve().parent
CACHE = ROOT/'.lab'
EXT = CACHE/'src'
FELICS = {73:'HIGHT_64_128',84:'LBlock_64_80',86:'LED_64_80',109:'Piccolo_64_80',
          113:'PRIDE_64_128',114:'PRINCE_64_128',123:'RECTANGLE_64_80',161:'TWINE_64_80'}
LWC = {50:'DryGASCON',59:'ForkAE',62:'GIFT-COFB',63:'LOTUS-AEAD',137:'Saturnin',144:'SKINNY-AEAD',145:'SKINNY-AEAD',158:'TinyJAMBU'}
SUP = {48:'deoxysii256v141',70:'grain128aeadv2',79:'jambuaes128v2'}
STREAM = {57:('f-fcsr','FFCSR',5,80,80),87:('lex','Lex',10,128,128),
          95:('mickey','Mickey',1,128,128),153:('sosemanuk','Sosemanuk',25,128,128)}
OTHER = {69,77,82,90,96,134,150,151,152}
IDS = set(FELICS)|set(LWC)|set(SUP)|set(STREAM)|OTHER


def compile_one(i):
    def build(base, files, flags=(), code='', cpp=False):
        cmd = ['g++' if cpp else 'gcc','-shared','-O1','-fwrapv','-fno-strict-aliasing',
               '-w','-I.',*flags,*files]
        if code:
            cmd += ['-x','c++' if cpp else 'c','-']
        cmd += ['-o',str(CACHE/f'{i}.dll')]
        subprocess.run(cmd,cwd=base,input=code.encode(),check=True)
    if i in FELICS:
        base = EXT/'FELICS/block_ciphers/source/ciphers'/(FELICS[i]+'_v01')/'source'
        build(base,sorted(x.name for x in base.glob('*.c') if x.name!='test_vectors.c'),
              ['-I../../../common','-DPC','-DSCENARIO=0'])
    elif i in LWC:
        base = EXT/'lightweight-crypto/src/individual'/LWC[i]
        build(base,sorted(x.name for x in base.glob('*.c')))
    elif i in SUP:
        base = EXT/'supercop/crypto_aead'/SUP[i]/'ref'
        if i in (70,79):
            (base/'crypto_aead.h').write_text('#include "api.h"')
        build(base,sorted(x.name for x in base.glob('*.c')))
    elif i in STREAM:
        folder,cls,rounds,ks,vs = STREAM[i]
        base = EXT/'CryptoStreams/streams/stream_ciphers/estream'/folder
        build(base,[next(base.glob('*.cpp')).name],['-I../../..','-static'],f"""
#include "ecrypt-sync.h"
extern "C" void apply(unsigned char *key,unsigned char *iv,unsigned char *in,unsigned char *out,int n,int dec) {{
    stream_ciphers::estream::ECRYPT_{cls} engine({rounds});
    engine.init();
    engine.keysetup(key,{ks},{vs});
    engine.ivsetup(iv);
    if(dec) engine.decrypt_bytes(in,out,n);
    else engine.encrypt_bytes(in,out,n);
}}""",True)
    elif i==69:
        build(EXT/'grain128a',['grain128a.c'])
    elif i==77:
        base = EXT/'idea_nxt'
        header = base/'nxt_common.h'
        header.write_text(header.read_text().replace('\nconst uint8 pad[32];','\nextern const uint8 pad[32];'))
        build(base,['nxt128.c','nxt_common.c'])
    elif i==82:
        build(EXT/'KLEIN/KLEIN_Cbenchmark',[],code='#include "klein64.h"\n')
    elif i==90:
        build(EXT/'skinny-c',['src/mantis-cipher.c'],['-Iinclude','-std=gnu99'])
    elif i==96:
        base = EXT/'Midori64'
        code = (base/'src/midori.c').read_text(encoding='utf8')
        build(base,[],['-Ilib'],code.replace('*/void midori(', '*/void duplicate_midori('))
    elif i==134:
        build(EXT/'libtomcrypt/src',['ciphers/safer/saferp.c'],['-Iheaders','-DLTC_NO_TEST','-DARGTYPE=4'])
    elif i in (150,151):
        build(EXT/'snow'/('snow1.0' if i==150 else 'snow2.0'),['snow.c' if i==150 else 'snow2.c'])
    elif i==152:
        build(EXT/'CryptoMobile/C_alg',['SNOW_3G.c'])


def build_all():
    CACHE.mkdir(exist_ok=True)
    pmac = EXT/'miscreant.py/miscreant/mac/pmac.py'
    pmac.write_text(pmac.read_text().replace('from cryptography.hazmat.backends.interfaces import CipherBackend',''))
    qarma = (EXT/'qarma64-python/qarma.py').read_text(encoding='utf8')
    (CACHE/'qarma.py').write_text(qarma.split('if __name__')[0],encoding='utf8')
    punk.prepare(EXT/'cryptopunk/src/scripts-es6')
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        jobs = {i:pool.submit(compile_one,i) for i in sorted(IDS)}
        failed = [i for i,j in jobs.items() if j.exception()]
    if failed:
        raise RuntimeError(f'Failed builds: {failed}')


if __name__=='__main__':
    from sources import fetch
    fetch(EXT)
    build_all()
    print('Built 32 native providers and prepared JavaScript and Python modules.')



