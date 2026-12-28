"""Regression tests for static triage; all PE fixtures are synthetic and never run."""
import hashlib, importlib.util, struct, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from test_engine import fixture
from pe_engine import analyze
from triage_engine import capabilities, compare_analyses, scan_local_yara, entropy_profile
from dotnet_engine import decode_user_strings
from noctistrace import write_comparison_report

class TriageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()
    def check(self,data=None,name="sample.exe",rules=None):
        p=self.root/name
        p.write_bytes(fixture() if data is None else data)
        result=analyze(p,yara_rules=rules)
        self.assertEqual(p.read_bytes(),fixture() if data is None else data)
        return result
    def test_section_hash(self):
        r=self.check()
        self.assertEqual(r["sections"][0]["sha256"],hashlib.sha256(fixture()[0x400:0x1400]).hexdigest())
        self.assertEqual(r["sections"][0]["hash_scope"],"Complete")
    def test_reference_counts(self):
        r=self.check()
        self.assertEqual(len(r["reference_checks"]),3)
        self.assertTrue(all(x["status"]=="Match" for x in r["reference_checks"]))
    def test_exphash(self):
        self.assertEqual(self.check()["file"]["exphash"],hashlib.md5(b"labfunc").hexdigest())
    def test_ordinal_details(self):
        d=bytearray(fixture());d[0x540:0x54d]=b'WS2_32.dll\0\0\0'
        r=self.check(d)
        self.assertEqual(r["imports"][1]["resolved_name"],"getsockopt")
        self.assertEqual(r["imports"][1]["ordinal"],7)
        self.assertEqual(r["libraries"][0]["normal"],2)
    def test_packing_single_rwx_not_elevated(self):
        self.assertNotEqual(self.check()["packing"]["status"],"Elevated packing evidence")
    def test_packer_correlated(self):
        d=bytearray(fixture())
        d[0x98+240:0x98+248]=b"UPX1\0\0\0\0"
        for i in range(16):struct.pack_into("<II",d,0x98+112+i*8,0,0)
        d[0x400:0x1400]=bytes(range(256))*16
        d[0x400:0x404]=b"UPX!"
        r=self.check(d)
        self.assertEqual(r["packing"]["status"],"Elevated packing evidence")
        self.assertIn("UPX",r["packing"]["packer_hints"])
        self.assertTrue(any(x["signal"]=="High-entropy executable section" for x in r["packing_evidence"]))
    def test_entropy_profile(self):
        pe=SimpleNamespace(n=8192,data=b"\0"*4096+bytes(range(256))*16,header_size=4096,sections=[])
        rows,profile=entropy_profile(pe)
        self.assertEqual([x["band"] for x in rows],["Low","High"])
        self.assertEqual(profile["high_entropy_blocks"],1)
    def test_overlay_header(self):
        overlay=b"PK\x03\x04"+b"test"
        r=self.check(fixture()+overlay)
        x=next(x for x in r["payloads"] if x["source"]=="Overlay")
        self.assertEqual(x["format"],"ZIP header")
        self.assertEqual(x["sha256"],hashlib.sha256(overlay).hexdigest())
    def test_embedded_location(self):
        r=self.check(fixture()+fixture())
        self.assertEqual(r["embedded_pe"][0]["location"],"Overlay")
        self.assertTrue(any("Embedded" in x["format"] for x in r["payloads"]))
    def test_ioc_fields(self):
        r=self.check()
        url=next(x for x in r["iocs"] if x["type"]=="URL")
        self.assertEqual(url["defanged"],"hxxps://example[.]com/test")
        self.assertEqual(url["offset"],"0x600")
        self.assertEqual(url["region"],".text")
        self.assertFalse(any(x["type"]=="Domain" and x["value"]=="example.com" for x in r["iocs"]))
    def test_invalid_ip(self):
        r=self.check(fixture()+b"\0 999.999.999.999 :: 2001:db8::1 \0")
        self.assertFalse(any(x["value"] in ("999.999.999.999","::") for x in r["iocs"]))
        self.assertTrue(any(x["type"]=="IPv6" and x["value"]=="2001:db8::1" for x in r["iocs"]))
    def test_us_heap(self):
        value="https://example.com".encode("utf-16le")
        heap=b"\0"+bytes([len(value)+1])+value+b"\0"
        pe=SimpleNamespace(data=heap,rva=lambda a,b:0)
        r=decode_user_strings(pe,{"mdrva":0,"mdsize":len(heap),"streams":[{"name":"#US","offset":"0x0","size":len(heap)}]})
        self.assertEqual(r[0]["text"],"https://example.com")
        self.assertEqual(r[0]["offset"],"0x2")
    def make_caps(self,apis,texts=()):
        r={"imports":[{"dll":"fixture.dll","function":a} for a in apis],"dotnet_pinvoke":[],"dotnet_methods":[],"strings":[{"text":s,"offset":0} for s in texts]}
        return {x["capability"] for x in capabilities(r)}
    def test_crypto_alone(self):
        self.assertNotIn("Encryption and file modification",self.make_caps(["CryptEncrypt"]))
    def test_crypto_correlated(self):
        self.assertIn("Encryption and file modification",self.make_caps(["CryptEncrypt","WriteFile"]))
    def test_credential_context(self):
        self.assertNotIn("Credential or browser-data references",self.make_caps(["CryptUnprotectData"]))
        self.assertIn("Credential or browser-data references",self.make_caps(["CryptUnprotectData"],["Login Data"]))
    def test_injection_context(self):
        self.assertIn("Process injection-related APIs",self.make_caps(["VirtualAllocEx","WriteProcessMemory"]))
    def test_comparison(self):
        a=self.check();b=self.check(name="copy.exe")
        x=compare_analyses(a,b)
        self.assertEqual(x["schema"],"noctistrace.compare.v1")
        self.assertTrue(x["identical_sha256"]);self.assertTrue(x["native_imphash_match"])
        self.assertEqual(x["metrics"][0]["jaccard_percent"],100.0)
        self.assertIsNone(next(row for row in x["metrics"] if row["metric"]=="P/Invoke")["jaccard_percent"])
        c=self.check(fixture()+b"new overlay",name="different.exe")
        self.assertFalse(compare_analyses(a,c)["identical_sha256"])
        out=self.root/"comparison.html";write_comparison_report(x,out)
        self.assertIn("Static sample comparison",out.read_text())
    def test_yara_status_unavailable(self):
        r=self.check(rules=self.root/"nonexistent.yar")
        self.assertTrue(r["yara_status"].startswith("Scan unavailable:"))
    @unittest.skipUnless(importlib.util.find_spec("yara"),"Optional YARA module not installed")
    def test_yara_match(self):
        p=self.root/"local.yar"
        p.write_text('rule Synthetic { strings: $s = "VirtualAllocEx" condition: $s }')
        r=self.check(rules=p)
        self.assertEqual(r["yara_matches"][0]["rule"],"Synthetic")
        self.assertIn("0x582",r["yara_matches"][0]["matches"])
    @unittest.skipUnless(importlib.util.find_spec("yara"),"Optional YARA module not installed")
    def test_bundled_yara_rules(self):
        rules=Path(__file__).resolve().parents[1]/"rules"/"triage.yar"
        data=fixture()+b"VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0"
        r=self.check(data=data,rules=rules)
        self.assertIn("NoctisTrace_Process_Memory_References",{x["rule"] for x in r["yara_matches"]})
    @unittest.skipUnless(importlib.util.find_spec("yara"),"Optional YARA module not installed")
    def test_yara_includes_disabled(self):
        p=self.root/"local.yar"
        p.write_text('include "other.yar"')
        with self.assertRaises(Exception):scan_local_yara(p,fixture())

if __name__=="__main__":unittest.main()
