import unittest, tempfile, struct, hashlib, json
from pathlib import Path
from pe_engine import analyze,PE,PEError,entropy,strings,embedded_pe,version_details,calculate_imphash,imphash_file
from noctistrace import write_report,summary

def fixture(is64=True):
    d=bytearray(0x1400)
    def put(o,fmt,*v):struct.pack_into('<'+fmt,d,o,*v)
    d[:2]=b'MZ';put(0x3c,'I',0x80);d[0x80:0x84]=b'PE\0\0'
    osize=240 if is64 else 224
    put(0x84,'HHIIIHH',0x8664 if is64 else 0x14c,1,0,0,0,osize,0x22)
    op=0x98
    put(op,'HBB',0x20b if is64 else 0x10b,14,0)
    put(op+16,'I',0x1000)
    put(op+(24 if is64 else 28),'Q' if is64 else 'I',0x140000000 if is64 else 0x400000)
    put(op+32,'II',0x1000,0x200);put(op+56,'II',0x3000,0x400);put(op+68,'HH',3,0x140)
    base=op+(112 if is64 else 96);put(base-4,'I',16)
    put(base+8,'II',0x1100,40)
    put(base+4*8,'II',0x1300,16)
    put(base+6*8,'II',0x1240,28)
    put(base+9*8,'II',0x1280,40 if is64 else 24)
    put(base,'II',0x1340,0x70)
    sec=op+osize;d[sec:sec+8]=b'.text\0\0\0';put(sec+8,'IIII',0x1000,0x1000,0x1000,0x400);put(sec+36,'I',0xE0000020)
    def off(r):return r-0x1000+0x400
    put(off(0x1100),'IIIII',0x1160,0,0,0x1140,0x1160)
    d[off(0x1140):off(0x1140)+13]=b'KERNEL32.dll\0'
    put(off(0x1160),'QQQ' if is64 else 'III',0x1180,1<<(63 if is64 else 31)|7,0)
    name=b'\0\0VirtualAllocEx\0';d[off(0x1180):off(0x1180)+len(name)]=name
    raw=b'https://example.com/test 192.0.2.1 <script>alert(1)</script>\x00';d[0x600:0x600+len(raw)]=raw
    wide='wide example'.encode('utf-16le');d[0x900:0x900+len(wide)]=wide
    put(off(0x1240),'IIHHIIII',0,0,0,0,2,33,0x1400,off(0x1400))
    d[off(0x1400):off(0x1400)+4]=b'RSDS'
    put(off(0x1400)+20,'I',1);d[off(0x1400)+24:off(0x1400)+33]=b'test.pdb\0'
    va=0x140000000 if is64 else 0x400000
    put(off(0x1280),'QQQQII' if is64 else 'IIIIII',0,0,0,va+0x12b0,0,0)
    put(off(0x12b0),'QQ' if is64 else 'II',va+0x1000,0)
    put(off(0x1340),'IIHHIIIIIII',0,0,0,0,0,1,1,1,0x1380,0x1384,0x1388)
    put(off(0x1380),'IIH',0x1000,0x1390,0)
    d[off(0x1390):off(0x1390)+9]=b'LabFunc\0\0'
    put(0x1300,'IHH',16,0x200,2)
    return bytes(d)

class EngineTest(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.p=Path(self.tmp.name)/"sample.exe"
    def tearDown(self):self.tmp.cleanup()
    def run_fixture(self,is64=True):
        self.p.write_bytes(fixture(is64));return analyze(self.p)
    def test_64(self):
        r=self.run_fixture();self.assertEqual(r['header']['machine'],'x86-64');self.assertEqual(r['header']['format'],'PE32+')
    def test_32(self):
        r=self.run_fixture(False);self.assertEqual(r['header']['machine'],'x86');self.assertEqual(len(r['imports']),2)
    def test_hash(self):
        r=self.run_fixture();self.assertEqual(r['file']['sha256'],hashlib.sha256(self.p.read_bytes()).hexdigest())
    def test_imports(self):
        r=self.run_fixture();self.assertEqual(r['imports'][0]['function'],'VirtualAllocEx');self.assertEqual(r['imports'][1]['function'],'Ordinal #7');self.assertIn('T1055',r['imports'][0]['technique'])
    def test_exports(self):
        r=self.run_fixture();self.assertEqual(r['exports'][0]['name'],'LabFunc')
    def test_tls(self):
        r=self.run_fixture();self.assertTrue(any(x['field']=='Callback 1 VA' for x in r['tls']))
    def test_debug(self):
        r=self.run_fixture();self.assertIn('test.pdb',r['debug'][0]['detail'])
    def test_cert(self):
        r=self.run_fixture();self.assertEqual(r['certificates'][0]['verification'],'Not verified')
    def test_ioc(self):
        r=self.run_fixture();self.assertTrue(any(x['type']=='IPv4' and x['value']=='192.0.2.1' for x in r['iocs']))
    def test_strings(self):
        r=self.run_fixture();self.assertTrue(any('wide example' in x['text'] for x in r['strings']))
    def test_rwx(self):
        r=self.run_fixture();self.assertEqual(r['sections'][0]['permissions'],'RWX');self.assertTrue(any(x['level']=='High' for x in r['indicators']))
    def test_report_escape(self):
        r=self.run_fixture();p=Path(self.tmp.name)/'report.html';write_report(r,p);s=p.read_text();self.assertIn('&lt;script&gt;',s);self.assertNotIn('<script>alert(1)</script>',s)
    def test_reject_nonpe(self):
        self.p.write_bytes(b'Not PE'*100)
        with self.assertRaises(PEError):analyze(self.p)
    def test_reject_truncated(self):
        self.p.write_bytes(fixture()[:100])
        with self.assertRaises(PEError):analyze(self.p)
    def test_input_unchanged(self):
        self.p.write_bytes(fixture());before=self.p.read_bytes();analyze(self.p);self.assertEqual(before,self.p.read_bytes())
    def test_entropy(self):
        self.assertEqual(entropy(b'aaaa'),0);self.assertEqual(entropy(bytes(range(256))),8.0)
    def test_embedded(self):
        out=embedded_pe(fixture()+fixture());self.assertEqual(len(out),1)
    def test_json(self):
        r=self.run_fixture();self.assertEqual(json.loads(json.dumps(r))['schema'],'noctistrace.analysis.v1')
    def test_imphash_ordinal_fallback_64(self):
        r=self.run_fixture()
        expected=hashlib.md5(b'kernel32.virtualallocex,kernel32.ord7').hexdigest()
        self.assertEqual(r['file']['imphash'],expected)
        self.assertEqual(imphash_file(self.p)[0],expected)
    def test_imphash_ordinal_fallback_32(self):
        r=self.run_fixture(False)
        expected=hashlib.md5(b'kernel32.virtualallocex,kernel32.ord7').hexdigest()
        self.assertEqual(r['file']['imphash'],expected)
    def test_imphash_known_ordinal(self):
        d=bytearray(fixture())
        d[0x540:0x54d]=b'WS2_32.dll\0\0\0'
        value,status=calculate_imphash(bytes(d))
        expected=hashlib.md5(b'ws2_32.virtualallocex,ws2_32.getsockopt').hexdigest()
        self.assertEqual(value,expected)
    def test_imphash_order_preserved(self):
        d=bytearray(fixture())
        struct.pack_into('<QQQ',d,0x560,1<<63|7,0x1180,0)
        value,status=calculate_imphash(bytes(d))
        self.assertEqual(value,hashlib.md5(b'kernel32.ord7,kernel32.virtualallocex').hexdigest())
    def test_imphash_delay_excluded(self):
        d=bytearray(fixture())
        struct.pack_into('<II',d,0x98+112+13*8,0x1500,64)
        struct.pack_into('<IIIIIIII',d,0x900,1,0x1140,0,0x1160,0x1160,0,0,0)
        value,status=calculate_imphash(bytes(d))
        self.assertEqual(value,hashlib.md5(b'kernel32.virtualallocex,kernel32.ord7').hexdigest())
    def test_imphash_no_imports(self):
        d=bytearray(fixture())
        struct.pack_into('<II',d,0x98+112+8,0,0)
        value,status=calculate_imphash(bytes(d))
        self.assertEqual(value,"")
        self.assertEqual(status,"No normal import table")
    def test_imphash_export(self):
        r=self.run_fixture()
        p=Path(self.tmp.name)/'report.html'
        write_report(r,p)
        self.assertIn(r["file"]["imphash"],p.read_text())
        self.assertIn("IMPHASH: "+r["file"]["imphash"],summary(r))
if __name__=='__main__':unittest.main()
