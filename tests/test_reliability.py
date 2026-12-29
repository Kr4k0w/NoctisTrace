"""Reliability regression tests use synthetic bytes exclusively; never execute fixtures."""
import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

from test_engine import fixture
from test_dotnet import clr_fixture
from test_gui import visual_fixture
from pe_engine import analyze,calculate_imphash
from triage_engine import compare_analyses,imphash_context,fuzzy_fingerprints,fuzzy_comparison,validate_reference_hash
from noctistrace import summary,comparison_summary,write_report,write_comparison_report


def packed_demo():
    d=bytearray(visual_fixture())
    # Make the deterministic high-entropy synthetic section executable.
    struct.pack_into("<I",d,0x98+240+40+36,0x60000020)
    return bytes(d)


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def analyze(self,data,name="synthetic.exe"):
        p=self.root/name;p.write_bytes(data)
        r=analyze(p)
        self.assertEqual(p.read_bytes(),data)
        return r
    def test_same_imphash_different_file_explicit_caution(self):
        data=packed_demo()
        a=self.analyze(data,"one.exe")
        b=bytearray(data);b[0x1610]^=1
        z=self.analyze(bytes(b),"two.exe")
        self.assertEqual(a["file"]["imphash"],z["file"]["imphash"])
        self.assertNotEqual(a["file"]["sha256"],z["file"]["sha256"])
        self.assertEqual(a["imphash_context"]["level"],"low")
        self.assertIn("executable entropy",a["packing"]["support_groups"])
        self.assertIn("sparse imports",a["packing"]["support_groups"])
        cmp=compare_analyses(a,z)
        self.assertIn("same_imphash_different_sha256",{x["code"] for x in cmp["warnings"]})
        self.assertIn("imphash_low_discrimination",{x["code"] for x in cmp["warnings"]})
        self.assertIn("Same native IMPHASH, different SHA-256",comparison_summary(cmp))
        self.assertEqual(cmp["fingerprint_states"]["sha256"],"Different")
        self.assertEqual(cmp["fingerprint_states"]["native_imphash"],"Match")
    def test_identical_file_does_not_invent_collision_warning(self):
        a=self.analyze(packed_demo())
        c=compare_analyses(a,a)
        self.assertTrue(c["identical_sha256"])
        self.assertNotIn("same_imphash_different_sha256",{x["code"] for x in c["warnings"]})
    def test_sparse_import_alone_reduces_discrimination(self):
        a=self.analyze(fixture())
        ctx=a["imphash_context"]
        self.assertEqual(ctx["unique_normal_imports"],2)
        self.assertIn("sparse_imports",{r["code"] for r in ctx["reasons"]})
        self.assertEqual(ctx["level"],"low")
        self.assertEqual(a["file"]["imphash"],calculate_imphash(fixture())[0])
    def test_entropy_only_data_is_not_strong_packing(self):
        d=bytearray(visual_fixture())
        struct.pack_into("<I",d,0x98+240+36,0x60000020)
        a=self.analyze(bytes(d))
        self.assertEqual(a["packing"]["status"],"Inconclusive")
        self.assertEqual(a["packing"]["high_entropy_sections"][0]["name"],".rdata")
        self.assertEqual(a["packing"]["support_groups"],[])
        self.assertIn("High-entropy sections:",summary(a))
    def test_embedded_header_context_without_packer_names(self):
        d=bytearray(fixture())
        # Avoid RWX context so the only new observation is an embedded header.
        struct.pack_into("<I",d,0x98+240+36,0x60000020)
        a=self.analyze(bytes(d)+fixture())
        self.assertEqual(a["packing"]["embedded_pe_headers"],1)
        self.assertEqual(a["packing"]["status"],"Inconclusive")
        self.assertIn("Embedded PE headers: 1",summary(a))
    def test_high_overall_entropy_without_packer_names(self):
        d=bytearray(fixture())
        struct.pack_into("<I",d,0x98+240+36,0x60000020)
        a=self.analyze(bytes(d)+bytes(range(256))*1024)
        self.assertTrue(a["packing"]["high_overall_entropy"])
        self.assertEqual(a["packing"]["status"],"Inconclusive")
        self.assertIn("High overall entropy:",summary(a))

    def test_repeated_high_entropy_not_independent_groups(self):
        d=bytearray(packed_demo())
        d[0x2400:0x3400]=bytes(range(256))*16
        struct.pack_into("<I",d,0x98+240+80+36,0x60000020)
        a=self.analyze(bytes(d))
        self.assertEqual(a["packing"]["support_groups"].count("executable entropy"),1)
        self.assertNotEqual(a["packing"]["status"],"Elevated packing evidence")
    def test_clr_candidate_is_separate(self):
        a=self.analyze(clr_fixture(),"clr.exe");b=self.analyze(clr_fixture()+b"overlay","different.exe")
        ctx=a["imphash_context"]
        self.assertEqual(ctx["kind"],"pestudio_clr_candidate")
        self.assertEqual(ctx["level"],"low")
        c=compare_analyses(a,b)
        self.assertFalse(c["native_imphash_match"])
        self.assertEqual(c["fingerprint_states"]["native_imphash"],"Unavailable")
        self.assertTrue(c["pinvoke_hash_match"])
        self.assertIn("experimental_clr_left",{x["code"] for x in c["warnings"]})
    def test_no_native_no_candidate(self):
        a=self.analyze(clr_fixture(empty=True))
        self.assertEqual(a["imphash_context"]["level"],"unavailable")
        self.assertEqual(a["imphash_context"]["kind"],"unavailable")
    def test_parser_coverage_warning(self):
        a=self.analyze(fixture())
        a["reference_checks"][0]["status"]="Difference — review tables"
        self.assertIn("parser_coverage",{x["code"] for x in imphash_context(a)["reasons"]})
    def test_reference_kind(self):
        a=self.analyze(clr_fixture())
        v=hashlib.md5(b"kernel32.gettickcount").hexdigest()
        self.assertEqual(validate_reference_hash(a,v,"clr-candidate")["status"],"match")
        self.assertEqual(validate_reference_hash(a,v)["status"],"unavailable")
        self.assertEqual(validate_reference_hash(a,"0"*32,"clr-candidate")["status"],"mismatch")
        with self.assertRaises(ValueError):validate_reference_hash(a,"wrong")
    def test_yara_same_rule_set_only(self):
        a=self.analyze(fixture());b=copy.deepcopy(a)
        for r in (a,b):
            r["yara_status"]="Completed: 1 rule match(es)"
            r["yara_matches"]=[{"rule":"Demo","namespace":"default"}]
        a["yara_rule_sha256"]="a"*64;b["yara_rule_sha256"]="b"*64
        m=next(x for x in compare_analyses(a,b)["metrics"] if x["metric"]=="YARA rules")
        self.assertIsNone(m["jaccard_percent"]);self.assertIsNone(m["common"])
        b["yara_rule_sha256"]=a["yara_rule_sha256"]
        m=next(x for x in compare_analyses(a,b)["metrics"] if x["metric"]=="YARA rules")
        self.assertEqual(m["jaccard_percent"],100.0)
    def test_case_sensitive_url_observables(self):
        a=self.analyze(fixture());b=copy.deepcopy(a)
        a["iocs"]=[{"type":"URL","value":"https://example.org/Path"}]
        b["iocs"]=[{"type":"URL","value":"https://example.org/path"}]
        m=next(x for x in compare_analyses(a,b)["metrics"] if x["metric"]=="IOC strings")
        self.assertEqual(m["jaccard_percent"],0.0)
    def test_fuzzy_optional_absent(self):
        with patch("triage_engine.importlib.import_module",side_effect=ImportError):
            r=fuzzy_fingerprints(fixture())
        self.assertTrue(all(not x["value"] and "unavailable" in x["status"] for x in r.values()))
    def test_fuzzy_distance_not_percentage(self):
        mods={"tlsh":SimpleNamespace(hash=lambda d:"T1"+"A"*70,diff=lambda a,b:42),"ssdeep":SimpleNamespace(hash=lambda d:"3:abcd:xyz",compare=lambda a,b:0)}
        with patch("triage_engine.importlib.import_module",side_effect=lambda x:mods[x]):
            h=fuzzy_fingerprints(fixture())
            result=fuzzy_comparison({"fuzzy_hashes":h},{"fuzzy_hashes":h})
        self.assertEqual(result[0]["value"],42)
        self.assertIn("not a percentage",result[0]["interpretation"])
        self.assertEqual(result[1]["value"],0)
    def test_fuzzy_invalid_values(self):
        mods={"tlsh":SimpleNamespace(hash=lambda d:"TNULL"),"ssdeep":SimpleNamespace(hash=lambda d:"3::")}
        with patch("triage_engine.importlib.import_module",side_effect=lambda x:mods[x]):
            self.assertTrue(all(not v["value"] for v in fuzzy_fingerprints(b"a").values()))
    def test_html_and_cli_include_caution(self):
        a=self.analyze(packed_demo());b=self.analyze(packed_demo()+b"different","other.exe")
        self.assertIn("IMPHASH context: Reduced discriminatory value",summary(a))
        report=self.root/"report.html";write_report(a,report)
        self.assertIn("IMPHASH reliability context",report.read_text())
        comp=self.root/"compare.html";write_comparison_report(compare_analyses(a,b),comp)
        self.assertIn("Same native IMPHASH, different SHA-256",comp.read_text())
    def test_cli_hash_and_reference_check(self):
        a=self.analyze(fixture());file=self.root/"synthetic.exe"
        cli=Path(__file__).resolve().parents[1]/"noctistrace.py"
        r=subprocess.run([sys.executable,str(cli),str(file),"--native-imphash"],capture_output=True,text=True)
        self.assertEqual(r.returncode,0);self.assertEqual(r.stdout.strip(),a["file"]["imphash"])
        r=subprocess.run([sys.executable,str(cli),str(file),"--check-imphash",a["file"]["imphash"]],capture_output=True,text=True)
        self.assertEqual(r.returncode,0);self.assertEqual(json.loads(r.stdout)["status"],"match")

if __name__=="__main__":unittest.main()
