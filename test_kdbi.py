import unittest
from unittest.mock import patch
from itertools import cycle
import kdbi as k
import lightweight as lw


class Checks(unittest.TestCase):
    def setUp(self):
        self.sk = k.MLKEM768PrivateKey.generate()
        self.pk = self.sk.public_key()
        self.roles = k.new_roles()
        self.ctx = k.context(self.pk,'test','archive',1)

    def seal(self,x):
        return k.wrap(x,self.pk,self.roles,self.ctx)

    def test_roundtrip(self):
        for length in (1,2,3,7,8,9,31,32,127,256,4096):
            x = k.token_bytes(length)
            b = self.seal(x)
            self.assertNotEqual(b,self.seal(x))
            self.assertEqual(x,k.unwrap(b,self.sk,self.roles,self.ctx))
            self.assertEqual(len(b),1190+(k.HEADER.unpack_from(b)[3]+7)//8)

    def test_changes(self):
        b = self.seal(bytes(32))
        with patch('kdbi.digits',side_effect=AssertionError):
            for offset in (0,4,5,6,29,37,38,70,1157,1158,-33,-1):
                z = bytearray(b)
                z[offset] ^= 1
                self.assertRaisesRegex(ValueError,'Envelope rejected',k.unwrap,bytes(z),self.sk,self.roles,self.ctx)
            for z in (b[:-1],b+b'x',b''):
                self.assertRaises(ValueError,k.unwrap,z,self.sk,self.roles,self.ctx)
            self.assertRaises(ValueError,k.unwrap,b,self.sk,self.roles,k.context(self.pk,'test','archive',2))
            self.assertRaises(ValueError,k.unwrap,b,self.sk,k.new_roles(),self.ctx)
            self.assertRaises(ValueError,k.unwrap,b,k.MLKEM768PrivateKey.generate(),self.roles,self.ctx)

    def test_padding_after_valid_mac(self):
        for _ in range(100):
            blob = self.seal(b'example')
            _,nonce,n,m,_ = k.HEADER.unpack_from(blob)
            if m%8:
                break
        self.assertTrue(m%8)
        kem = blob[70:1158]
        key,_ = k.keys(self.sk.decapsulate(kem),self.roles,nonce,kem,n)
        body = blob[:-33]+bytes([blob[-33]|1])
        tag = k.hmac.digest(key,k.LABEL+body,'sha256')
        with patch('kdbi.digits',side_effect=AssertionError):
            self.assertRaises(ValueError,k.unwrap,body+tag,self.sk,self.roles,self.ctx)

    def test_guards(self):
        self.assertRaises(ValueError,self.seal,b'')
        self.assertRaises(ValueError,self.seal,bytes(k.LIMIT+1))
        self.assertRaises(ValueError,k.check_roles,[self.roles[0]]*3)
        for v in (0,255):
            with patch('kdbi.hmac.digest',return_value=bytes([v])*32):
                self.assertRaises(k.BudgetError,list,k.digits(bytes(32),b'A',5))
        self.assertEqual(list(k.layout(3,iter([0,3]))),[(0,True),(3,True)])
        self.assertEqual(list(k.layout(3,iter([4]))),[(3,False)])

    def test_trace(self):
        x = k.unpack(bytes.fromhex('b2aa6750'))[:28]
        a = [7,1,6,7,1,0,4,3]
        b = [4,7,9,4,4,4,1,2]
        c = [7,9,3,7,8,2]
        y = k.insert(x,iter(a),cycle(b'0'))
        self.assertEqual(len(y),35)
        self.assertEqual(k.pack(y).hex(),'b22a4c4d20')
        k.reverse(y,iter(b))
        self.assertEqual(k.pack(y).hex(),'d884a32b40')
        k.toggle(y,iter(c))
        self.assertEqual(k.pack(y).hex(),'da85836b00')
        self.assertEqual(k.stream(k.pack(y),35,bytes(range(32))).hex(),'e378a816c0')
        k.toggle(y,iter(c))
        k.reverse(y,iter(b))
        self.assertEqual(k.extract(y,28,iter(a)),x)

    def test_lightweight(self):
        self.assertEqual(lw.present(bytes(10),bytes(8),False).hex(),'5579c1387b228445')
        self.assertEqual(lw.trivium(bytes(10),bytes(10),bytes(8)).hex(),'fbe0bf265859051b')
        for i,x,y in [(143,'65656877','c69be9bb'),(154,'6574694c','a86842f2')]:
            self.assertEqual(lw.small(i,bytes.fromhex('1918111009080100'),bytes.fromhex(x),False).hex(),y)


if __name__ == '__main__':
    unittest.main()

