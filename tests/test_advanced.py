"""Synthetic bytes only; no fixture is executed."""
import hashlib
import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pefile
from advanced_engine import (address, authentihash, batch_scan, binary_comparison,
    disassemble_bytes, find_bytes, integrity, load_config, pe_checksum, relocations,
    rich_header, verified_sample)
from pe_engine import analyze, PE
from noctistrace import write_report, summary
from test_engine import fixture

ROOT=Path(__file__).resolve().parent.parent

def sample(is64=True, signed=False):
    d=bytearray(fixture(is64))
    dirs=0x98+(112 if is64 else 96)
    # Remove the old synthetic misplaced certificate.
    struct.pack_into("<II",d,dirs+32,0,0)
    d[0x400:0x403]=b"\x90\x90\xc3"  # nop, nop, ret — inspection only
    if signed:
        # Structurally valid dummy WIN_CERTIFICATE, NOT a real signature.
        d.extend(struct.pack("<IHH8s",16,0x200,2,b"TESTONLY"))
        struct.pack_into("<II",d,dirs+32,len(d)-16,16)
    return d

def parsed(d):
    p=PE(bytes(d));p.parse();return p

def add_rich(d):
    key=0x12345678
    clear=struct.pack("<6I",0x536e6144,0,0,0,0x01021234,5)
    encoded=b"".join(struct.pack("<I",word^key) for (word,) in struct.iter_unpack("<I",clear))
    d[0x40:0x40+len(encoded)+8]=encoded+b"Rich"+struct.pack("<I",key)
    return clear

def add_load(d,is64):
    dirs=0x98+(112 if is64 else 96)
    size=148 if is64 else 92
    struct.pack_into("<II",d,dirs+80,0x1600,size)
    off=0xa00
    struct.pack_into("<I",d,off,size)
    struct.pack_into("<Q" if is64 else "<I",d,off+(88 if is64 else 60),0x401234)
    struct.pack_into("<I",d,off+(144 if is64 else 88),0x500)
    return off

def add_reloc(d,words=(0x3010,0)):
    dirs=0x98+(112 if struct.unpack_from("<H",d,0x98)[0]==0x20b else 96)
    length=8+2*len(words)
    struct.pack_into("<II",d,dirs+40,0x1700,length)
    struct.pack_into("<II",d,0xb00,0x1000,length)
    struct.pack_into("<"+"H"*len(words),d,0xb08,*words)

class AdvancedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name);self.p=self.root/"sample.exe"
    def tearDown(self):self.tmp.cleanup()
    def analyze_bytes(self,d):
        self.p.write_bytes(d);return analyze(self.p)
    def cli(self,*args):
        return subprocess.run([sys.executable,str(ROOT/"noctistrace.py"),*map(str,args)],capture_output=True,text=True,check=False)
    def test_rich_decoded_profile(self):
        d=sample();clear=add_rich(d)
        entries,meta,h=rich_header(parsed(d))
        self.assertEqual(h,hashlib.md5(clear).hexdigest())
        self.assertEqual(entries,[dict(product_id=0x102,build=0x1234,count=5,compid="0x1021234")])
        self.assertIn("not a verified",str(meta))
    def test_rich_false_marker(self):
        d=sample();d[0x50:0x54]=b"Rich"
        self.assertEqual(rich_header(parsed(d))[2],"")
    def test_rich_ambiguity(self):
        d=sample();add_rich(d);key=0x999
        d[0x60:0x78]=struct.pack("<4I",0x536e6144^key,key,key,key)+b"Rich"+struct.pack("<I",key)
        self.assertEqual(rich_header(parsed(d))[2],"")
    def test_checksum_pefile_reference(self):
        for is64 in (False,True):
            for tail in (b"",b"\x01",b"\x01\x02\x03"):
                d=sample(is64)+tail
                struct.pack_into("<I",d,0x98+64,0xdeadbeef)
                reference=pefile.PE(data=bytes(d),fast_load=True)
                self.assertEqual(pe_checksum(d,0x98+64),reference.generate_checksum())
                reference.close()
    def test_checksum_match(self):
        d=sample();struct.pack_into("<I",d,0x98+64,pe_checksum(d,0x98+64))
        self.assertEqual(integrity(parsed(d))[3],"Match")
        d[-1]^=1;self.assertEqual(integrity(parsed(d))[3],"Mismatch")
    def test_authentihash_exact_ranges(self):
        for is64 in (False,True):
            d=sample(is64)
            c=0x98+64;s=0x98+(112 if is64 else 96)+32
            expected=hashlib.sha256(d[:c]+d[c+4:s]+d[s+8:]).hexdigest()
            actual,status=authentihash(parsed(d))
            self.assertEqual(actual,expected)
            self.assertIn("Calculated",status)
    def test_authentihash_checksum_certificate_invariance(self):
        d=sample();base=authentihash(parsed(d))[0]
        signed=sample(signed=True)
        struct.pack_into("<I",signed,0x98+64,123)
        self.assertEqual(authentihash(parsed(signed))[0],base)
        signed[-1]^=1;self.assertEqual(authentihash(parsed(signed))[0],base)
        signed[0x400]^=1;self.assertNotEqual(authentihash(parsed(signed))[0],base)
    def test_authentihash_with_noncertificate_overlay(self):
        d=sample();d.extend(b"OVERLAY!")
        h=authentihash(parsed(d))[0]
        self.assertNotEqual(h,authentihash(parsed(sample()))[0])
        d.extend(struct.pack("<IHH8s",16,0x200,2,b"TESTONLY"))
        struct.pack_into("<II",d,0x98+112+32,len(d)-16,16)
        self.assertEqual(authentihash(parsed(d))[0],h)
    def test_authentihash_malformed_layout_refusal(self):
        d=sample(signed=True);d.extend(b"trailing")
        self.assertFalse(authentihash(parsed(d))[0])
        d=sample();struct.pack_into("<I",d,0x98+240+20,0x600)
        self.assertFalse(authentihash(parsed(d))[0])
        d=sample();struct.pack_into("<I",d,0x98+240+16,0x2000)
        self.assertFalse(authentihash(parsed(d))[0])
    @unittest.skipUnless(importlib.util.find_spec("lief"),"Optional LIEF unavailable")
    def test_authentihash_lief_reference(self):
        import lief
        for is64 in (False,True):
            for signed in (False,True):
                d=sample(is64,signed)
                b=lief.PE.parse(bytes(d))
                self.assertEqual(bytes(b.authentihash_sha256).hex(),authentihash(parsed(d))[0])
    def test_address_three_types(self):
        p=parsed(sample())
        for kind,v in (("RVA",0x1000),("VA",0x140001000),("Offset",0x400)):
            m=address(p,kind,v);self.assertEqual(m["status"],"Mapped");self.assertEqual(m["mappings"][0]["offset"],0x400)
    def test_address_virtual_tail(self):
        d=sample();struct.pack_into("<I",d,0x98+240+8,0x1800)
        self.assertIn("Virtual-only",address(parsed(d),"RVA",0x2500)["status"])
    def test_address_ambiguous(self):
        p=parsed(sample());p.sections.append(dict(p.sections[0]))
        self.assertIn("Ambiguous",address(p,"RVA",0x1000)["status"])
    def test_address_raw_overlay(self):
        d=sample();d.extend(b"overlay")
        self.assertIn("without",address(parsed(d),"Offset",0x1400)["status"])
    def test_loadconfig_versions_and_flags(self):
        for is64 in (False,True):
            d=sample(is64);add_load(d,is64);meta,fields=load_config(parsed(d))
            self.assertEqual(fields["GuardFlags"],0x500)
            self.assertEqual(fields["SecurityCookie"],0x401234)
            self.assertIn("Parsed",meta[0]["value"])
    def test_loadconfig_partial(self):
        d=sample();off=add_load(d,True);struct.pack_into("<I",d,off,999)
        meta,fields=load_config(parsed(d))
        self.assertEqual(meta[0]["value"],"Partial")
    def test_reloc_valid(self):
        d=sample(False);add_reloc(d)
        rows,meta=relocations(parsed(d))
        self.assertEqual(rows[0]["target_rva"],0x1010)
        self.assertEqual(rows[0]["offset"],0x410)
        self.assertEqual(rows[1]["type"],"ABSOLUTE (padding)")
        self.assertEqual(meta[0]["value"],"Parsed")
    def test_reloc_highadj_consumes_second_word(self):
        d=sample(False);add_reloc(d,(0x4010,0x2222,0,0))
        rows,meta=relocations(parsed(d))
        self.assertEqual(len(rows),3);self.assertEqual(rows[0]["adjustment"],"0x2222")
    def test_reloc_malformed(self):
        d=sample();add_reloc(d);struct.pack_into("<I",d,0xb04,0)
        rows,meta=relocations(parsed(d))
        self.assertEqual(meta[0]["value"],"Partial");self.assertFalse(rows)
    @unittest.skipUnless(shutil.which("objdump") or importlib.util.find_spec("capstone"),"No static decoder")
    def test_real_disassembly(self):
        p=parsed(sample())
        rows,status=disassemble_bytes(p.data,p.header,p.sections,size=3)
        self.assertEqual([r["mnemonic"] for r in rows],["nop","nop","ret"])
        self.assertEqual([r["offset"] for r in rows],[0x400,0x401,0x402])
    def test_disassembly_no_entry(self):
        d=sample();struct.pack_into("<I",d,0x98+16,0)
        p=parsed(d);rows,status=disassemble_bytes(p.data,p.header,p.sections)
        self.assertFalse(rows);self.assertIn("zero entry",status)
    def test_disassembly_non_executable_and_limit(self):
        p=parsed(sample());p.sections[0]["permissions"]="R--"
        self.assertFalse(disassemble_bytes(p.data,p.header,p.sections)[0])
        with self.assertRaises(ValueError):disassemble_bytes(p.data,p.header,p.sections,size=4097)
    def test_hex_search(self):
        self.assertEqual(find_bytes(b"zABCABC", "41 42 43",start=2),4)
        self.assertEqual(find_bytes(b"zABC","ABC","ASCII"),1)
        with self.assertRaises(ValueError):find_bytes(b"a","",mode="ASCII")
    def test_changed_file_guard(self):
        r=self.analyze_bytes(sample());self.p.write_bytes(b"MZ")
        with self.assertRaisesRegex(ValueError,"changed"):verified_sample(r)
    def test_binary_diff_and_imphash(self):
        d=sample();r=self.analyze_bytes(d)
        q=self.root/"other.exe";d[0x400]^=1;q.write_bytes(d);t=analyze(q)
        out=binary_comparison(r,t)
        self.assertEqual(out["byte_diff"]["different_bytes"],1)
        self.assertEqual(out["sections"][0]["status"],"Different bytes")
        self.assertEqual(r["file"]["imphash"],t["file"]["imphash"])
    def test_binary_diff_changed_input_refused(self):
        r=self.analyze_bytes(sample());self.p.write_bytes(b"MZ")
        self.assertIn("Unavailable",binary_comparison(r,r)["byte_diff"]["status"])
    def test_batch_skips_nonpe_and_symlinks(self):
        self.p.write_bytes(sample());(self.root/"notes.txt").write_text("hello")
        (self.root/"copy.exe").symlink_to(self.p)
        (self.root/"broken.exe").write_bytes(b"MZ")
        sub=self.root/"child";sub.mkdir();(sub/"nested").write_bytes(sample(False))
        r=batch_scan(self.root,analyze,recursive=True)
        self.assertEqual(len(r["results"]),3)
        self.assertEqual([x["status"] for x in r["results"]].count("Analyzed"),2)
        self.assertEqual(r["non_pe_skipped"],1)
    def test_batch_limit_and_cancel(self):
        self.p.write_bytes(sample());(self.root/"b.exe").write_bytes(sample())
        with patch("advanced_engine.MAX_BATCH_FILES",1):
            self.assertTrue(batch_scan(self.root,analyze)["limit_reached"])
        self.assertTrue(batch_scan(self.root,analyze,cancelled=lambda:True)["cancelled"])
    def test_cli_address_and_disasm(self):
        self.p.write_bytes(sample())
        r=self.cli(self.p,"--address","RVA:1000")
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout)["mappings"][0]["offset"],1024)
        if shutil.which("objdump") or importlib.util.find_spec("capstone"):
            r=self.cli(self.p,"--disasm","entry","--disasm-bytes","3")
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(json.loads(r.stdout)["rows"][-1]["mnemonic"],"ret")
    def test_cli_batch_iocs_and_input_protection(self):
        self.p.write_bytes(sample())
        output=self.root/"batch.json";r=self.cli("--batch",self.root,"--json",output)
        self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(len(json.loads(output.read_text())["results"]),1)
        ioc=self.root/"iocs.json";r=self.cli(self.p,"--ioc-export",ioc)
        self.assertEqual(r.returncode,0,r.stderr);self.assertIn("Unverified",json.loads(ioc.read_text())["note"])
        self.assertNotEqual(self.cli(self.p,"--ioc-export",self.p).returncode,0)
        self.assertEqual(self.p.read_bytes(),sample())
    def test_report_fields(self):
        d=sample();add_rich(d);add_load(d,True);add_reloc(d)
        r=self.analyze_bytes(d);output=self.root/"test.html";write_report(r,output)
        html=output.read_text()
        for word in ("Authentihash","Rich Header","Load Config","Base Relocations","ATT&amp;CK"):
            self.assertIn(word,html)
        self.assertIn(r["file"]["authentihash_sha256"],summary(r))
        self.assertEqual(self.p.read_bytes(),d)

if __name__=="__main__":unittest.main()
