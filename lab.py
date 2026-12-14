"""One-message research fixtures. Some algorithms are deliberately obsolete."""
from secrets import token_bytes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes, aead
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import x25519, rsa, padding
from cryptography.hazmat.primitives import hashes
from Cryptodome.Cipher import AES, ChaCha20_Poly1305
import providers
import classical, lightweight, public_examples
import kdbi as k
import extended

MODES = {9:modes.CTR,12:modes.CBC,13:modes.CTR,170:modes.XTS}
AE = {14:aead.AESCCM,15:aead.AESCCM,16:aead.AESGCM,17:aead.AESGCMSIV,
      19:aead.AESSIV,37:aead.AESCCM,40:aead.ChaCha20Poly1305,61:aead.AESGCM}
BASE_IDS = public_examples.IDS | lightweight.IDS | providers.IDS | classical.IDS | set(MODES) | set(AE) | {51,75,103,105,129,130,131,132,163,166}

IDS = BASE_IDS | extended.IDS

def encrypt(i, data):
    """Return ciphertext and a one-message decryptor retaining out-of-band parameters."""
    if i in extended.IDS:
        return extended.encrypt(i,data)
    if i in public_examples.IDS:
        return public_examples.encrypt(i,data)
    if i in lightweight.IDS:
        return lightweight.encrypt(i,data)
    if i in providers.IDS:
        return providers.adapter(i,data)
    if i in classical.IDS:
        return classical.encrypt(i,data)
    if i in (105,163):
        pad = token_bytes(len(data))
        def xor(msg):
            return bytes(a^b for a,b in zip(msg,pad,strict=True))
        return xor(data), xor
    if i in MODES:
        key = token_bytes({9:16,170:64}.get(i,32))
        cipher = Cipher(algorithms.AES(key), MODES[i](token_bytes(16)))
        def run(op,msg):
            return op.update(msg)+op.finalize()
        return run(cipher.encryptor(),data),lambda x:run(cipher.decryptor(),x)
    if i in AE:
        key = token_bytes({19:64,37:16,61:16}.get(i,32))
        cipher = AE[i](key,**({'tag_length':8} if i==15 else {}))
        if i==19:
            return cipher.encrypt(data,[]),lambda x:cipher.decrypt(x,[])
        iv = token_bytes(12)
        return iv+cipher.encrypt(iv,data,None),lambda x:cipher.decrypt(x[:12],x[12:],None)
    if i in (51,103,166):
        key = token_bytes(32)
        def new(iv):
            if i==166:
                return ChaCha20_Poly1305.new(key=key,nonce=iv)
            return AES.new(key,AES.MODE_EAX if i==51 else AES.MODE_OCB,nonce=iv)
        size = 24 if i==166 else 12
        iv = token_bytes(size)
        return iv+b''.join(new(iv).encrypt_and_digest(data)),lambda x:new(x[:size]).decrypt_and_verify(x[size:-16],x[-16:])
    if i==75:
        sk = x25519.X25519PrivateKey.generate()
        suite = hpke.Suite(hpke.KEM.X25519,hpke.KDF.HKDF_SHA256,hpke.AEAD.CHACHA20_POLY1305)
        return suite.encrypt(data,sk.public_key()),lambda x:suite.decrypt(x,sk)
    if i in (129,130,131,132):
        sk = rsa.generate_private_key(65537,3072)
        pad = padding.PKCS1v15() if i==132 else padding.OAEP(padding.MGF1(hashes.SHA256()),hashes.SHA256(),None)
        if i==130:
            key,iv = token_bytes(32),token_bytes(12)
            blob = sk.public_key().encrypt(key,pad)+iv+aead.AESGCM(key).encrypt(iv,data,None)
            return blob,lambda x:aead.AESGCM(sk.decrypt(x[:384],pad)).decrypt(x[384:396],x[396:],None)
        return sk.public_key().encrypt(data,pad),lambda x:sk.decrypt(x,pad)
    raise NotImplementedError(i)


def evaluate(i):
    msg = classical.sample(i) if i in classical.IDS else extended.sample(i)
    base, decrypt = encrypt(i,msg)
    private = k.MLKEM768PrivateKey.generate()
    public, roles = private.public_key(), k.new_roles()
    ctx = k.context(public,'fixture-'+str(i),'sample',1)
    recovered = k.unwrap(k.wrap(base,public,roles,ctx),private,roles,ctx)
    if recovered != base or decrypt(recovered) != msg or base == msg:
        raise AssertionError(i)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--scope',choices=('base','new','all'),default='all')
    scope = parser.parse_args().scope
    selected = {'base':BASE_IDS,'new':extended.IDS,'all':IDS}[scope]
    if IDS!=set(range(1,173)) or BASE_IDS & extended.IDS:
        raise AssertionError('Unexpected catalogue IDs')
    if scope!='base':
        extended.ready()
    for i in sorted(selected):
        evaluate(i)
        print(i,'PASS')
    print(len(selected),'tested profiles,',len(IDS)-len(selected),'not selected')




