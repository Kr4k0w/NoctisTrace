"""Run the safe, deterministic corpus with optional local YARA and LIEF bindings.

These files are synthetic PE-format bytes, not runnable programs or malware.
Expected primary digests are explicit, independently specified normalized strings.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from test_engine import fixture
from test_dotnet import clr_fixture
from test_imphash_audit import ordinal_fixture, no_normal, CANONICAL
from pe_engine import PE
from imphash_audit import cross_validate, inspect_native


def corpus():
    named=bytearray(fixture());struct.pack_into("<Q",named,0x568,0)
    dll=bytearray(named);struct.pack_into("<H",dll,0x96,0x2022)
    rev=bytearray(fixture());struct.pack_into("<QQQ",rev,0x560,(1<<63)|7,0x1180,0)
    multi=bytearray(fixture())
    struct.pack_into("<II",multi,0x98+112+8,0x1100,60)
    struct.pack_into("<IIIII",multi,0x514,0x11d0,0,0,0x11c0,0x11d0)
    multi[0x5c0:0x5cb]=b"USER32.dll\0"
    struct.pack_into("<QQ",multi,0x5d0,0x11f0,0)
    multi[0x5f0:0x5fe]=b"\0\0MessageBoxA\0"
    delay=bytearray(no_normal(fixture()))
    struct.pack_into("<II",delay,0x98+112+13*8,0x1500,64)
    struct.pack_into("<IIIIIIII",delay,0x900,1,0x1140,0,0x1160,0x1160,0,0,0)
    malformed=bytearray(fixture());struct.pack_into("<II",malformed,0x98+112+8,0x1100,20)
    return [
        ("PE32_named_and_ordinal",fixture(False),CANONICAL,None,"native"),
        ("PE64_named_and_ordinal",fixture(),CANONICAL,None,"native"),
        ("DLL_named_only",bytes(dll),"kernel32.virtualallocex",None,"native"),
        ("reordered_thunks",bytes(rev),"kernel32.ord7,kernel32.virtualallocex",None,"native"),
        ("multiple_libraries",bytes(multi),CANONICAL+",user32.messageboxa",None,"native"),
        ("known_ws2_32_ordinal",ordinal_fixture("WS2_32.dll",7),"ws2_32.virtualallocex,ws2_32.getsockopt",None,"native"),
        ("wsock32_ordinal_diagnostic",ordinal_fixture("WSOCK32.dll",10),"wsock32.virtualallocex,wsock32.inet_addr","wsock32.virtualallocex,wsock32.ioctlsocket","diagnostic"),
        ("no_native_directory",no_normal(fixture()),None,None,"absent"),
        ("delay_imports_only",bytes(delay),None,None,"absent"),
        ("managed_clr",clr_fixture(),None,None,"absent"),
        ("descriptor_terminator_outside_directory",bytes(malformed),CANONICAL,None,"uncertain"),
    ]


def digest(s):
    return hashlib.md5(s.encode()).hexdigest() if s else ""


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--require-yara",action="store_true",help="Fail when real YARA validation is unavailable.")
    p.add_argument("--require-lief",action="store_true",help="Fail when real LIEF PEFILE-mode validation is unavailable.")
    p.add_argument("--json",action="store_true",help="Machine-readable corpus report to stdout.")
    args=p.parse_args(argv)
    results=[]
    for name,data,expected,alternate,kind in corpus():
        pe=PE(data);pe.parse();imports=pe.imports()
        native=inspect_native(data)
        v=cross_validate(data,native,imports,pe.warnings)
        y=v["yara"]; l=v["lief"]
        primary_ok=native["value"]==digest(expected) and native["normalized_input"]==expected

        def engine_ok(observation, required):
            if observation["status"]=="Unavailable":
                return not required
            if kind=="absent":
                return observation["comparison"]=="NOT_APPLICABLE" and observation["parsed_count"]==0
            if observation["status"]!="Computed" or observation["parsed_count"]!=native["parsed_count"]:
                return False
            if observation["value"]==digest(expected):
                return observation["comparison"]=="MATCH"
            return kind=="diagnostic" and observation["value"]==digest(alternate) and observation["comparison"]=="MISMATCH"

        acceptable=engine_ok(y,args.require_yara) and engine_ok(l,args.require_lief)
        if kind=="native":
            acceptable &= v["coverage"]=="Parsed sequence agrees" and v["status"] in ("MATCH","UNAVAILABLE")
        elif kind=="diagnostic":
            acceptable &= v["status"] in ("MATCH","MISMATCH","UNAVAILABLE")
        elif kind=="absent":
            acceptable &= v["status"]=="NOT_APPLICABLE"
        else:
            acceptable &= v["coverage"]=="Incomplete or uncertain"
        ok=primary_ok and acceptable
        results.append(dict(case=name,sha256=hashlib.sha256(data).hexdigest(),expected_primary=digest(expected) or None,
                            pefile=native["value"] or None,pefile_version=native["version"],
                            yara=y["value"] or None,yara_version=y["version"],yara_comparison=y["comparison"],yara_count=y["parsed_count"],
                            lief=l["value"] or None,lief_version=l["version"],lief_comparison=l["comparison"],lief_count=l["parsed_count"],
                            status=v["status"],coverage=v["coverage"],expected_kind=kind,
                            expected_diagnostic=digest(alternate) or None,passed=ok,
                            yara_detail=y["detail"],lief_detail=l["detail"]))
    if args.json:
        print(json.dumps(results,indent=2))
    else:
        for r in results:
            print(f'{"PASS" if r["passed"] else "REVIEW"} {r["case"]}: {r["status"]} / {r["coverage"]} | YARA {r["yara_comparison"]} | LIEF {r["lief_comparison"]}')
            if not r["passed"]:
                print("   pefile:",r["pefile"],"YARA:",r["yara"],r["yara_detail"],"LIEF:",r["lief"],r["lief_detail"])
        print(f'{sum(r["passed"] for r in results)}/{len(results)} expectations met.')
        print("Required engines: "+(", ".join(name for name,required in (("YARA",args.require_yara),("LIEF",args.require_lief)) if required) or "none (optional)."))
    return 0 if all(r["passed"] for r in results) else 1


if __name__=="__main__":raise SystemExit(main())
