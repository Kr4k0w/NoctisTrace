"""Synthetic, non-executable metadata fixtures; no user malware distributed."""
import hashlib, struct, tempfile, unittest
from pathlib import Path
from test_engine import fixture
from pe_engine import PE,analyze,pinvoke_hash_file,compatible_imphash_file,pestudio_clr_candidate,imphash_file
from dotnet_engine import inspect_dotnet,pinvoke_hash
from noctistrace import write_report,summary

def clr_fixture(empty=False):
    d=bytearray(fixture())
    p=0x98+112
    struct.pack_into('<II',d,p+8,0,0)  # native imports deliberately absent
    struct.pack_into('<II',d,p+14*8,0x1800,72)
    strings=bytearray(b'\0')
    def st(s):
        n=len(strings);strings.extend(s.encode()+b'\0');return n
    module=st('Synthetic.dll');typename=st('TestType');namespace=st('Example')
    fn1=st('GetTickCount');fn2=st('GetCurrentProcessId');dll=st('KERNEL32.dll')
    assembly=st('Synthetic');ref=st('mscorlib')
    entries={}
    entries[0]=[struct.pack('<HHHHH',0,module,1,0,0)]
    entries[2]=[struct.pack('<IHHHHH',0,typename,namespace,0,1,1)]
    entries[6]=[struct.pack('<IHHHHH',0,0x80,0x2091,name,1,1) for name in (fn1,fn2)]
    entries[26]=[struct.pack('<H',dll)]
    if not empty:entries[28]=[struct.pack('<HHHH',0x140,(idx<<1)|1,name,1) for idx,name in enumerate((fn1,fn2),1)]
    entries[32]=[struct.pack('<IHHHHIHHH',0x8004,1,0,0,0,0,0,assembly,0)]
    entries[35]=[struct.pack('<HHHHIHHHH',4,0,0,0,0,0,ref,0,0)]
    valid=sum(1<<t for t in entries)
    tables=struct.pack('<IBBBBQQ',0,2,0,0,1,valid,0)
    tables+=b''.join(struct.pack('<I',len(entries[t])) for t in sorted(entries))
    tables+=b''.join(b''.join(entries[t]) for t in sorted(entries))
    streams=[('#~',tables),('#Strings',bytes(strings)),('#GUID',bytes(16)),('#Blob',b'\0\x03\x00\x00\x01')]
    version=b'v4.0.30319\0\0'
    root=struct.pack('<IHHII',0x424A5342,1,1,0,len(version))+version+struct.pack('<HH',0,len(streams))
    pad=lambda s:s+b'\0'*((-len(s))%4)
    names=[pad(n.encode()+b'\0') for n,_ in streams]
    off=len(root)+sum(8+len(n) for n in names)
    headers=b''; payload=b''
    for (name,raw),n in zip(streams,names):
        headers+=struct.pack('<II',off,len(raw))+n
        payload+=pad(raw);off+=len(pad(raw))
    md=root+headers+payload
    struct.pack_into('<IHHIIII',d,0xc00,72,2,5,0x1848,len(md),1,0)
    d[0xc18:0xc48]=bytes(48);d[0xc48:0xc48+len(md)]=md
    return bytes(d)

class DotNetTest(unittest.TestCase):
    def inspect(self,data):
        pe=PE(data);pe.parse();return inspect_dotnet(pe)
    def test_synthetic_metadata(self):
        r=self.inspect(clr_fixture());self.assertEqual(r["dotnet"]["status"],"Parsed CLR metadata");self.assertEqual(len(r["dotnet_pinvoke"]),2);self.assertEqual(r["dotnet_pinvoke"][0]["function"],"GetTickCount")
    def test_fingerprint(self):
        r=self.inspect(clr_fixture());expect=hashlib.md5(b"kernel32.gettickcount,kernel32.getcurrentprocessid").hexdigest();self.assertEqual(r["dotnet"]["pinvoke_hash"],expect)
    def test_not_native_imphash(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"synthetic.exe";p.write_bytes(clr_fixture());r=analyze(p)
            self.assertEqual(r["file"]["imphash"],"");self.assertTrue(r["file"]["pinvoke_hash"]);self.assertEqual(pinvoke_hash_file(p)[0],r["file"]["pinvoke_hash"])
            self.assertIn("P/Invoke hash (CLR; not native IMPHASH)",summary(r))
            h=Path(tmp)/'report.html';write_report(r,h);self.assertIn(r["file"]["pinvoke_hash"],h.read_text())
    def test_no_pinvoke(self):
        r=self.inspect(clr_fixture(empty=True));self.assertEqual(r["dotnet"]["status"],"Parsed CLR metadata");self.assertEqual(r["dotnet"]["pinvoke_hash"],"")
    def test_native_pe(self):
        r=self.inspect(fixture());self.assertFalse(r["dotnet"]["present"]);self.assertEqual(r["dotnet"]["pinvoke_hash"],"")
    def test_malformed_metadata(self):
        d=bytearray(clr_fixture());d[0xc48:0xc4c]=b'BAD!'
        r=self.inspect(bytes(d));self.assertTrue(r["dotnet"]["present"]);self.assertIn("incomplete",r["dotnet"]["status"]);self.assertFalse(r["dotnet"]["pinvoke_hash"])
    def test_metadata_size_limit(self):
        d=bytearray(clr_fixture());struct.pack_into('<I',d,0xc0c,64*1024*1024)
        r=self.inspect(bytes(d));self.assertIn("inspection limit",r["dotnet"]["status"])
    def test_order_preserved(self):
        rows=[{"dll":"KERNEL32.dll","function":"GetTickCount"},{"dll":"kernel32.dll","function":"GetCurrentProcessId"}]
        self.assertNotEqual(pinvoke_hash(rows),pinvoke_hash(list(reversed(rows))))
    def test_metadata_assemblies_and_types(self):
        r=self.inspect(clr_fixture())
        self.assertEqual(r["dotnet_assemblies"][0]["name"],"Synthetic")
        self.assertEqual(r["dotnet_assemblies"][1]["name"],"mscorlib")
        self.assertEqual(r["dotnet_types"][0]["name"],"Example.TestType")
        self.assertEqual(len(r["dotnet_methods"]),2)
    def test_repro_marker(self):
        d=bytearray(fixture());struct.pack_into('<I',d,0x640+12,16)
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"repro.exe";p.write_bytes(d);r=analyze(p)
            self.assertEqual(r["header"]["timestamp_kind"],"Reproducible-build marker")
            self.assertNotIn("Unusual compilation timestamp",[x["title"] for x in r["indicators"]])
    def test_pestudio_candidate_first_mapping(self):
        pe=PE(clr_fixture());pe.parse();m=inspect_dotnet(pe)
        value,status,source=pestudio_clr_candidate(pe,m)
        self.assertEqual(source,"kernel32.gettickcount")
        self.assertEqual(value,hashlib.md5(source.encode()).hexdigest())
        self.assertNotEqual(value,m["dotnet"]["pinvoke_hash"])
    def test_pestudio_candidate_multi_module_not_validated(self):
        pe=PE(clr_fixture());pe.parse();m=inspect_dotnet(pe)
        m["dotnet_pinvoke"][1]["dll"]="other.dll"
        value,status,_=pestudio_clr_candidate(pe,m)
        self.assertEqual(value,"");self.assertIn("multiple",status)
    def test_pestudio_candidate_rejected_for_native_or_delay_directory(self):
        for index in (1,12,13):
            pe=PE(clr_fixture());pe.parse();m=inspect_dotnet(pe)
            pe.dirs[index]=(0x1100,8)
            value,status,_=pestudio_clr_candidate(pe,m)
            self.assertEqual(value,"")
    def test_compatible_cli_and_native_remain_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"synthetic.exe";p.write_bytes(clr_fixture())
            value,status,kind=compatible_imphash_file(p)
            self.assertEqual(kind,"pestudio_clr_candidate")
            self.assertEqual(value,hashlib.md5(b"kernel32.gettickcount").hexdigest())
            self.assertEqual(imphash_file(p)[0],"")
            r=analyze(p);self.assertEqual(r["file"]["imphash"],"")
            self.assertEqual(r["file"]["pestudio_imphash_candidate"],value)
            self.assertEqual(r["file"]["imphash_display"],value)
            self.assertIn(value,summary(r))
            self.assertIn("PEStudio-compatible CLR Hash (validated scope)",summary(r))
            self.assertIn("4 synthetic cases and 1 real-world sample",r["file"]["pestudio_imphash_status"])
            h=Path(tmp)/"report.html";write_report(r,h);self.assertIn(value,h.read_text())
            self.assertIn("PEStudio-compatible CLR Hash (validated scope)",h.read_text())
            self.assertIn("not validated on every assembly",h.read_text())
    def test_compatible_prefer_native(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"native.exe";p.write_bytes(fixture())
            value,status,kind=compatible_imphash_file(p)
            self.assertEqual(kind,"native")
            self.assertEqual(value,imphash_file(p)[0])
    def test_compatible_absent_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"empty.exe";p.write_bytes(clr_fixture(empty=True))
            value,status,kind=compatible_imphash_file(p)
            self.assertEqual(value,"")
            self.assertEqual(kind,"unavailable")
if __name__=="__main__":unittest.main()
