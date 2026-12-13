"""Measure complete-object overhead. Sizes vary across runs."""
import statistics
import kdbi as k

def measure():
    sk = k.MLKEM768PrivateKey.generate()
    pk, roles = sk.public_key(), k.new_roles()
    print('bytes,trials,min,median,max')
    for size,trials in [(32,20),(256,20),(1024,20),(4096,20),(16384,20),(65536,20),(1048576,1)]:
        lengths = []
        for j in range(trials):
            ctx = k.context(pk,'opaque',str(size),j)
            data = k.token_bytes(size)
            blob = k.wrap(data,pk,roles,ctx)
            m = k.HEADER.unpack_from(blob)[3]
            if len(blob)!=1190+(m+7)//8 or k.unwrap(blob,sk,roles,ctx)!=data:
                raise AssertionError(size)
            lengths.append(len(blob))
        print(size,trials,min(lengths),statistics.median(lengths),max(lengths),sep=',',flush=True)

if __name__=='__main__':
    measure()

