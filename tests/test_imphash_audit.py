"""Known-input regressions and real YARA integration when available.
All executable-format fixtures are synthetic byte arrays, never executed.
"""
import copy
import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from test_engine import fixture
from test_dotnet import clr_fixture
from pe_engine import PE, analyze
from imphash_audit import inspect_native, cross_validate, yara_native, lief_native, EMPTY_MD5
from triage_engine import compare_analyses
from noctistrace import summary, write_report

# Constants independently calculated from the explicit normalized import strings.
CANONICAL = "kernel32.virtualallocex,kernel32.ord7"
CANONICAL_MD5 = "02aa5344b20f34b776e8210d3d549584"

def ordinal_fixture(dll, ordinal):
    d=bytearray(fixture())
    d[0x540:0x54d]=dll.encode().ljust(13,b"\0")
    struct.pack_into("<Q",d,0x568,(1<<63)|ordinal)
    return bytes(d)

def no_normal(data):
    d=bytearray(data);struct.pack_into("<II",d,0x98+112+8,0,0)
    return bytes(d)

def observation(value=CANONICAL_MD5,count=2,status="Computed"):
    return dict(engine="YARA pe.imphash()",version="test-double",value=value,parsed_count=count,status=status,detail="Synthetic audit test observation")

def lief_observation(value=CANONICAL_MD5,count=2,status="Computed"):
    return dict(engine="LIEF PEFILE",version="test-double",value=value,parsed_count=count,status=status,detail="Synthetic audit test observation")


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def report(self,data,name="synthetic.exe"):
        p=self.root/name;p.write_bytes(data);r=analyze(p);self.assertEqual(p.read_bytes(),data);return r
    def audit(self,data,y,l=None):
        p=PE(data);p.parse();imports=p.imports()
        return cross_validate(data,inspect_native(data),imports,p.warnings,yara_observation=y,lief_observation=l if l is not None else lief_observation("",None,"Unavailable"))

    def test_known_native_canonical_pe32_and_pe64(self):
        for bit in (False,True):
            with self.subTest(bit=bit):
                a=inspect_native(fixture(bit))
                self.assertEqual(a["normalized_input"],CANONICAL)
                self.assertEqual(a["value"],CANONICAL_MD5)
                self.assertEqual(a["sequence_status"],"Reproduced")
                self.assertEqual(a["normalized_count"],2)
                self.assertEqual(a["rows"][1]["ordinal"],7)
                self.assertEqual(a["rows"][1]["resolution"],"Ordinal fallback")

    def test_named_only_dll_and_order(self):
        d=bytearray(fixture());struct.pack_into("<Q",d,0x568,0)
        struct.pack_into("<H",d,0x96,0x2022)
        a=inspect_native(bytes(d))
        self.assertEqual(a["normalized_input"],"kernel32.virtualallocex")
        self.assertEqual(a["value"],hashlib.md5(b"kernel32.virtualallocex").hexdigest())

    def test_wsock32_alternate_does_not_replace_primary(self):
        a=inspect_native(ordinal_fixture("WSOCK32.dll",10))
        self.assertEqual(a["value"],"5776b618d89fd1fd8f1069dfd168f8a6")
        self.assertEqual(a["ordinal_alternate"]["value"],"1ee8bf1eee621f47ba6f7af8a3e0c18c")
        v=self.audit(ordinal_fixture("WSOCK32.dll",10),observation(a["ordinal_alternate"]["value"]))
        self.assertEqual(v["status"],"MISMATCH")
        self.assertTrue(v["primary"]["ordinal_alternate"]["matches_yara"])
        self.assertEqual(v["primary"]["value"],a["value"])

    def test_known_ws2_32_resolution(self):
        a=inspect_native(ordinal_fixture("WS2_32.dll",7))
        self.assertEqual(a["rows"][1]["resolution"],"Ordinal table")
        self.assertEqual(a["rows"][1]["normalized"],"ws2_32.getsockopt")

    def test_engine_match_and_internal_ordered_input(self):
        v=self.audit(fixture(),observation())
        self.assertEqual(v["status"],"MATCH")
        self.assertEqual(v["coverage"],"Parsed sequence agrees")
        self.assertEqual(v["ordered_sequence_status"],"Match")
        self.assertEqual(v["primary"]["normalized_input"],CANONICAL)

    def test_same_digest_different_count_is_mismatch(self):
        v=self.audit(fixture(),observation(count=1))
        self.assertEqual(v["status"],"MISMATCH")
        self.assertEqual(v["coverage"],"Incomplete or uncertain")

    def test_different_digest_does_not_override_primary(self):
        v=self.audit(fixture(),observation("0123456789abcdef0123456789abcdef"))
        self.assertEqual(v["status"],"MISMATCH")
        self.assertEqual(v["primary"]["value"],CANONICAL_MD5)

    def test_count_match_different_order_does_not_certify_coverage(self):
        data=fixture();p=PE(data);p.parse();rows=p.imports()
        v=cross_validate(data,inspect_native(data),list(reversed(rows)),p.warnings,yara_observation=observation())
        self.assertEqual(v["status"],"MATCH")
        self.assertEqual(v["coverage"],"Incomplete or uncertain")
        self.assertNotEqual(v["ordered_sequence_status"],"Match")

    def test_unavailable_yara_not_claimed_match(self):
        v=self.audit(fixture(),observation("",None,"Unavailable"))
        self.assertEqual(v["status"],"UNAVAILABLE")
        self.assertEqual(v["primary"]["value"],CANONICAL_MD5)

    def test_three_matching_engines(self):
        v=self.audit(fixture(),observation(),lief_observation())
        self.assertEqual(v["status"],"MATCH")
        self.assertEqual(v["matching_engines"],["pefile","YARA","LIEF"])
        self.assertEqual(v["lief"]["comparison"],"MATCH")

    def test_lief_mismatch_even_when_yara_matches(self):
        v=self.audit(fixture(),observation(),lief_observation(count=1))
        self.assertEqual(v["status"],"MISMATCH")
        self.assertEqual(v["disagreeing_engines"],["LIEF"])
        self.assertEqual(v["primary"]["value"],CANONICAL_MD5)

    def test_lief_only_match_with_yara_unavailable(self):
        v=self.audit(fixture(),observation("",None,"Unavailable"),lief_observation())
        self.assertEqual(v["status"],"MATCH")
        self.assertEqual(v["matching_engines"],["pefile","LIEF"])
        self.assertEqual(v["unavailable_engines"],["YARA"])

    def test_lief_zero_imports_disagreement(self):
        v=self.audit(fixture(),observation(),lief_observation("",0,"No normal imports"))
        self.assertEqual(v["status"],"MISMATCH")
        self.assertEqual(v["lief"]["comparison"],"MISMATCH")

    def test_lief_timeout_is_unavailable(self):
        with patch("imphash_audit.importlib.util.find_spec",return_value=object()), patch("imphash_audit.subprocess.run",side_effect=subprocess.TimeoutExpired("worker",20)):
            actual=lief_native(fixture())
        self.assertEqual(actual["status"],"Unavailable")
        self.assertIn("timed out",actual["detail"])
        self.assertFalse(actual["value"])

    def test_lief_worker_failure_is_unavailable(self):
        with patch("imphash_audit.importlib.util.find_spec",return_value=object()), patch("imphash_audit.subprocess.run",return_value=SimpleNamespace(returncode=-11)):
            actual=lief_native(fixture())
        self.assertEqual(actual["status"],"Unavailable")
        self.assertFalse(actual["value"])

    def test_lief_worker_uses_bytes_and_isolated_python(self):
        data=fixture()
        completed=SimpleNamespace(returncode=0,stdout=json.dumps(lief_observation()).encode())
        with patch("imphash_audit.importlib.util.find_spec",return_value=object()), patch("imphash_audit.subprocess.run",return_value=completed) as run:
            actual=lief_native(data)
        self.assertEqual(actual["value"],CANONICAL_MD5)
        self.assertIn("-I",run.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["input"],data)

    def test_clr_no_imports_not_applicable_and_never_uses_empty_md5(self):
        r=self.report(clr_fixture())
        self.assertEqual(r["imphash_validation"]["status"],"NOT_APPLICABLE")
        self.assertFalse(r["file"]["imphash"])
        self.assertTrue(r["file"]["pestudio_imphash_candidate"])
        self.assertTrue(r["file"]["pinvoke_hash"])
        self.assertNotIn("N/A — N/A",summary(r))

    def test_delay_only_not_native(self):
        d=bytearray(no_normal(fixture()))
        struct.pack_into("<II",d,0x98+112+13*8,0x1500,64)
        struct.pack_into("<IIIIIIII",d,0x900,1,0x1140,0,0x1160,0x1160,0,0,0)
        r=self.report(bytes(d))
        self.assertEqual(r["imphash_validation"]["status"],"NOT_APPLICABLE")
        self.assertFalse(r["file"]["imphash"])
        self.assertTrue(any(x["kind"]=="Delay" for x in r["imports"]))

    def test_missing_descriptor_terminator_warns(self):
        d=bytearray(fixture());struct.pack_into("<II",d,0x98+112+8,0x1100,20)
        check=self.audit(bytes(d),observation())
        self.assertEqual(check["coverage"],"Incomplete or uncertain")
        self.assertTrue(any("Descriptor terminator" in x for x in check["limitations"]))

    def test_inconsistent_directory_never_certifies_absence(self):
        d=bytearray(fixture());struct.pack_into("<II",d,0x98+112+8,0,40)
        v=self.audit(bytes(d),observation("",0,"No normal imports"))
        self.assertEqual(v["coverage"],"Incomplete or uncertain")
        self.assertNotEqual(v["status"],"NOT_APPLICABLE")

    def test_yara_absent_but_primary_valid_disagrees_when_zero_confirmed(self):
        v=self.audit(fixture(),observation("",0,"No normal imports"))
        self.assertEqual(v["status"],"MISMATCH")

    def test_yara_console_callback_uses_real_digest_field(self):
        def match(**kwargs):
            self.assertEqual(kwargs["timeout"],10)
            self.assertEqual(kwargs["data"],fixture())
            for message in ("NC_COUNT:2","NC_HASH:"+CANONICAL_MD5):kwargs["console_callback"](message)
            return [object()]
        module=SimpleNamespace(__version__="test-double",compile=lambda **kw:SimpleNamespace(match=match))
        with patch("imphash_audit.importlib.import_module",return_value=module):
            actual=yara_native(fixture())
        self.assertEqual(actual["value"],CANONICAL_MD5)
        self.assertEqual(actual["parsed_count"],2)

    def test_yara_empty_hash_not_published(self):
        def match(**kw):
            kw["console_callback"]("NC_COUNT:0")
            kw["console_callback"]("NC_HASH:"+EMPTY_MD5)
            return [object()]
        module=SimpleNamespace(__version__="test-double",compile=lambda **kw:SimpleNamespace(match=match))
        with patch("imphash_audit.importlib.import_module",return_value=module):
            self.assertFalse(yara_native(fixture())["value"])

    def test_yara_no_callback_unavailable(self):
        module=SimpleNamespace(__version__="test-double",compile=lambda **kw:SimpleNamespace(match=lambda **kw:[object()]))
        with patch("imphash_audit.importlib.import_module",return_value=module):
            self.assertEqual(yara_native(fixture())["status"],"Unavailable")

    def test_compare_alert_includes_engine_disagreement(self):
        r=self.report(fixture());r["imphash_validation"]["status"]="MISMATCH"
        out=compare_analyses(r,copy.deepcopy(r))
        self.assertIn("imphash_engine_disagreement_left",{w["code"] for w in out["warnings"]})

    def test_reports_show_input_and_both_engines(self):
        r=self.report(fixture());p=self.root/"report.html";write_report(r,p)
        self.assertIn("Native IMPHASH cross-validation",p.read_text())
        self.assertIn(CANONICAL,p.read_text())
        self.assertIn("IMPHASH cross-validation:",summary(r))
        self.assertIn("LIEF (PEFILE)",summary(r))
        self.assertIn("LIEF (PEFILE)",p.read_text())
        self.assertIn("lief",json.loads(json.dumps(r))["imphash_validation"])

    def test_strict_cli_never_outputs_clr_candidate_as_native(self):
        p=self.root/"managed.exe";p.write_bytes(clr_fixture())
        cli=Path(__file__).resolve().parents[1]/"noctistrace.py"
        def cmd(*args):return subprocess.run([sys.executable,str(cli),str(p),*args],capture_output=True,text=True)
        a=cmd("--imphash");self.assertNotEqual(a.returncode,0);self.assertFalse(a.stdout.strip())
        b=cmd("--clr-candidate");self.assertEqual(b.returncode,0);self.assertIn("not native IMPHASH",b.stderr)
        c=cmd("--imphash-details");self.assertEqual(c.returncode,2);self.assertEqual(json.loads(c.stdout)["status"],"NOT_APPLICABLE")

@unittest.skipUnless(importlib.util.find_spec("yara"),"Real yara-python unavailable")
class RealYaraAuditTests(unittest.TestCase):
    def test_real_yara_native_pe32_pe64_and_empty(self):
        for data in (fixture(False),fixture()):
            native=yara_native(data)
            self.assertEqual(native["value"],CANONICAL_MD5,native)
            self.assertEqual(native["parsed_count"],2,native)
        actual=yara_native(clr_fixture())
        self.assertEqual(actual["status"],"No normal imports",actual)
        self.assertFalse(actual["value"])

@unittest.skipUnless(importlib.util.find_spec("lief"),"Real LIEF unavailable")
class RealLiefAuditTests(unittest.TestCase):
    def test_real_lief_native_pe32_pe64_and_empty(self):
        for data in (fixture(False),fixture()):
            native=lief_native(data)
            self.assertEqual(native["value"],CANONICAL_MD5,native)
            self.assertEqual(native["parsed_count"],2,native)
        actual=lief_native(clr_fixture())
        self.assertEqual(actual["status"],"No normal imports",actual)
        self.assertFalse(actual["value"])

if __name__=="__main__":unittest.main()
