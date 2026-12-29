#!/usr/bin/env python3
"""Offline calibration of NoctisTrace's PEStudio-compatible CLR hash (validated scope).

The fixture files contain PE/CLI metadata only; never load or execute them.
Reference hashes are collected manually from the exact files in PEStudio.
"""
import argparse
import csv
import hashlib
import json
import re
import shlex
import struct
import subprocess
import sys
from pathlib import Path

HOME=Path(__file__).resolve().parent
SAMPLES=HOME/"samples"
MANIFEST=HOME/"manifest.json"
REFERENCES=HOME/"pestudio-observations.csv"
FIELDS=["case","file","sha256_expected","pestudio_version","pestudio_sha256","pestudio_status","pestudio_imphash","notes"]
MD5=re.compile(r"[0-9a-f]{32}")
SHA256=re.compile(r"[0-9a-f]{64}")
VERSION=re.compile(r"\d+(?:\.\d+){1,3}")
def md5(s):return hashlib.md5(s.encode("utf-8")).hexdigest()
def sha(data):return hashlib.sha256(data).hexdigest()
def canonical(d,f):
    d=d.lower()
    if d.endswith((".dll",".ocx",".sys")):d=d[:-4]
    return d+"."+f.lower()
def pair(dll,function,managed=None):
    return dict(dll=dll,function=function,managed_member=managed or function)

A=pair("KERNEL32.dll","GetTickCount")
B=pair("KERNEL32.dll","GetCurrentProcessId")
C=pair("KERNEL32.dll","GetCurrentThreadId")
U=pair("USER32.dll","GetDesktopWindow")
CASES=[
 ("01_first_then_second",[A,B],"First/whole/last hypotheses",True,False,False),
 ("02_reverse_order",[B,A],"Reverse metadata order",True,False,False),
 ("03_same_first_new_tail",[A,C],"Same first item with a different following item",True,False,False),
 ("04_only_first",[A],"Single declaration; cannot distinguish first from all",True,False,False),
 ("05_three_declarations",[A,B,C],"Longer import sequence",True,False,False),
 ("06_case_variant",[pair("kernel32.DLL","GETTICKCOUNT"),B|{"dll":"kernel32.DLL"}],"Literal case normalization; metadata-only case probe",True,False,False),
 ("07_no_extension",[pair("kernel32","GetTickCount"),pair("kernel32","GetCurrentProcessId")],"DLL suffix normalization",True,False,False),
 ("08_managed_alias",[pair("KERNEL32.dll","GetTickCount","ManagedTick"),B],"ImportName versus managed MethodDef name",True,False,False),
 ("09_duplicate_import",[pair("KERNEL32.dll","GetTickCount","TickOne"),pair("KERNEL32.dll","GetTickCount","TickTwo")],"Duplicate imported symbol; distinct managed members",True,False,False),
 ("10_pe32_same_order",[A,B],"PE32 architecture, same metadata order",False,False,False),
 ("11_multi_library",[A,U],"Multiple libraries; outside current candidate profile",True,False,False),
 ("12_multi_library_reversed",[U,A],"Multiple libraries reversed; outside current profile",True,False,False),
 ("13_no_pinvoke",[],"No P/Invoke negative control",True,False,False),
 ("14_normal_native_import",[A,B],"Native import/IAT present; do not count as CLR match",True,True,False),
 ("15_invalid_module_reference",[A,B],"Intentional malformed ModuleRef negative control",True,False,True),
 ("16_one_dll_ordinal_literal",[pair("KERNEL32.dll","#1"),B],"Ordinal-like literal: exploratory metadata-only probe",True,False,False),
]

def make_pe(name,pairs,is64=True,native=False,invalid=False):
    # Small inspection fixture DLL. No IL/native code, no entrypoint.
    # Table widths are 2 bytes in this bounded tiny metadata layout.
    strings=bytearray(b"\0")
    indexes={}
    def st(s):
        if s in indexes:return indexes[s]
        indexes[s]=len(strings);strings.extend(s.encode("utf-8")+b"\0");return indexes[s]
    module=st(name+".dll")
    modtype=st("<Module>")
    typ=st("Probe")
    namespace=st("NoctisTrace.Validation")
    obj=st("Object")
    system=st("System")
    assembly=st(name)
    mscorlib=st("mscorlib")
    libs=list(dict.fromkeys(p["dll"] for p in pairs))
    entries={0:[struct.pack("<HHHHH",0,module,1,0,0)],
             1:[struct.pack("<HHH",6,obj,system)], # ResolutionScope: AssemblyRef RID 1
             2:[struct.pack("<IHHHHH",0,modtype,0,0,1,1),
                struct.pack("<IHHHHH",0x181,typ,namespace,5,1,1)], # TypeDef extends TypeRef RID 1
             32:[struct.pack("<IHHHHIHHH",0x8004,1,0,0,0,0,0,assembly,0)],
             35:[struct.pack("<HHHHIHHHH",4,0,0,0,0,0,mscorlib,0,0)]}
    # Public static P/Invoke declarations, no method bodies or calls.
    if pairs:
        entries[6]=[struct.pack("<IHHHHH",0,0x80,0x2096,st(p["managed_member"]),1,1) for p in pairs]
        entries[26]=[struct.pack("<H",st(d)) for d in libs]
        entries[28]=[struct.pack("<HHHH",0x101,(i<<1)|1,st(p["function"]),
                                 (len(libs)+1 if invalid and i==len(pairs) else libs.index(p["dll"])+1))
                     for i,p in enumerate(pairs,1)]
    mask=sum(1<<i for i in entries)
    tables=struct.pack("<IBBBBQQ",0,2,0,0,1,mask,1<<28 if pairs else 0)
    tables+=b"".join(struct.pack("<I",len(entries[i])) for i in sorted(entries))
    tables+=b"".join(b"".join(entries[i]) for i in sorted(entries))
    def pad(b):return b+b"\0"*((-len(b))%4)
    # Signature: default static, no parameters, uint32 result; declarations only.
    streams=[("#~",tables),("#Strings",bytes(strings)),("#GUID",hashlib.sha256(name.encode()).digest()[:16]),
             ("#Blob",b"\0\x03\x00\x00\x09"),("#US",b"\0")]
    version=pad(b"v4.0.30319\0")
    root=struct.pack("<IHHII",0x424a5342,1,1,0,len(version))+version+struct.pack("<HH",0,len(streams))
    names=[pad(n.encode()+b"\0") for n,_ in streams]
    cursor=len(root)+sum(8+len(n) for n in names)
    headers=b"";body=b""
    for (_,raw),n in zip(streams,names):
        headers+=struct.pack("<II",cursor,len(raw))+n
        body+=pad(raw);cursor+=len(pad(raw))
    md=root+headers+body
    d=bytearray(0x1000)
    def put(o,fmt,*v):struct.pack_into("<"+fmt,d,o,*v)
    d[:2]=b"MZ";put(0x3c,"I",0x80);d[0x80:0x84]=b"PE\0\0"
    osize=240 if is64 else 224
    put(0x84,"HHIIIHH",0x8664 if is64 else 0x14c,1,0,0,0,osize,0x2022 if is64 else 0x2102)
    op=0x98
    put(op,"HBB",0x20b if is64 else 0x10b,14,0)
    put(op+8,"I",0xe00);put(op+16,"I",0);put(op+20,"I",0x2000)
    if not is64:put(op+24,"I",0x2000)
    put(op+(24 if is64 else 28),"Q" if is64 else "I",0x180000000 if is64 else 0x10000000)
    put(op+32,"II",0x2000,0x200)
    put(op+40,"HHHHHH",6,0,0,0,6,0)
    put(op+56,"II",0x4000,0x200);put(op+68,"HH",3,0x100)
    put(op+72,"QQQQ" if is64 else "IIII",0x100000,0x1000,0x100000,0x1000)
    dirs=op+(112 if is64 else 96);put(dirs-4,"I",16)
    put(dirs+14*8,"II",0x2000,72)
    sec=op+osize;d[sec:sec+8]=b".rdata\0\0"
    put(sec+8,"IIII",0xe00,0x2000,0xe00,0x200);put(sec+36,"I",0x40000040)
    put(0x200,"IHHIIII",72,2,5,0x2048,len(md),1,0)
    assert len(md)+0x248<0xc00
    d[0x248:0x248+len(md)]=md
    if native:
        # A benign native import descriptor used as an exclusion control.
        put(dirs+8,"II",0x2a00,40)
        put(dirs+12*8,"II",0x2a60,16 if is64 else 8)
        put(0xc00,"IIIII",0x2a40,0,0,0x2a80,0x2a60)
        put(0xc40,"QQ" if is64 else "II",0x2aa0,0)
        put(0xc60,"QQ" if is64 else "II",0x2aa0,0)
        d[0xc80:0xc8d]=b"KERNEL32.dll\0"
        d[0xca0:0xca0+len(b"\0\0GetTickCount\0")]=b"\0\0GetTickCount\0"
    return bytes(d)

def eligible(pairs,native,invalid):
    return bool(pairs and not native and not invalid and len({p["dll"].lower() for p in pairs})==1)
def generate():
    SAMPLES.mkdir(exist_ok=True)
    records=[]
    for name,pairs,reason,is64,native,invalid in CASES:
        data=make_pe(name,pairs,is64,native,invalid)
        filename=name+".dll";p=SAMPLES/filename
        if p.exists() and p.read_bytes()!=data:
            raise ValueError(f"Existing fixture differs; refusing overwrite: {p}")
        p.write_bytes(data)
        ok=eligible(pairs,native,invalid)
        tokens=[canonical(r["dll"],r["function"]) for r in pairs]
        records.append(dict(case=name,file=filename,sha256=sha(data),purpose=reason,architecture="PE32+" if is64 else "PE32",
                            mappings=pairs,native=native,invalid=invalid,eligible=ok,
                            expected_candidate=md5(tokens[0]) if ok else "",
                            expected_pinvoke=md5(",".join(tokens)) if pairs and not invalid else ""))
    content=json.dumps(dict(schema="noctistrace.clr-corpus.v1",fixtures=records),indent=2)+"\n"
    if MANIFEST.exists() and MANIFEST.read_text()!=content:raise ValueError("Manifest differs; refusing overwrite.")
    MANIFEST.write_text(content,encoding="utf-8")
    if not REFERENCES.exists():
        with REFERENCES.open("x",encoding="utf-8",newline="") as f:
            w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader()
            for x in records:
                w.writerow(dict(case=x["case"],file=x["file"],sha256_expected=x["sha256"]))
    print(f"{len(records)} metadata-only PE fixtures generated/verified. Observation CSV preserved.")

def run_tool(command,args):
    p=subprocess.run([*command,*args],check=False,capture_output=True,text=True,timeout=60,encoding="utf-8",errors="replace")
    if p.returncode:
        raise RuntimeError(f"NoctisTrace exit {p.returncode}: {p.stderr.strip()[:400]}")
    return p.stdout

def run_corpus(tool,out):
    command=shlex.split(tool)
    if not command:raise ValueError("Missing NoctisTrace command.")
    version=run_tool(command,["--version"]).strip()
    records=json.loads(MANIFEST.read_text())["fixtures"]
    results=[]
    for x in records:
        p=SAMPLES/x["file"]
        if sha(p.read_bytes())!=x["sha256"]:raise ValueError(f"Fixture changed: {p.name}")
        r=json.loads(run_tool(command,["--cli",str(p),"--json","-"]))
        f=r["file"];m=r["dotnet"]
        if f["sha256"]!=x["sha256"]:raise ValueError("Analysis SHA-256 mismatch")
        rows=[{k:y.get(k) for k in ("row","dll","function","managed_member")} for y in r["dotnet_pinvoke"]]
        actual=[{k:y[k] for k in ("dll","function","managed_member")} for y in rows]
        mappings_ok=(actual==x["mappings"] and [y["row"] for y in rows]==list(range(1,len(rows)+1))) if not x["invalid"] else True
        expected_native=md5("kernel32.gettickcount") if x["native"] else ""
        checks=dict(mapping_order=mappings_ok,candidate=f["pestudio_imphash_candidate"]==x["expected_candidate"],
                    pinvoke=f["pinvoke_hash"]==x["expected_pinvoke"],native=f["imphash"]==expected_native)
        item=dict(case=x["case"],sha256=x["sha256"],candidate=f["pestudio_imphash_candidate"],
                  candidate_input=f["pestudio_imphash_input"],candidate_status=f["pestudio_imphash_status"],
                  pinvoke=f["pinvoke_hash"],pinvoke_status=m["pinvoke_hash_status"],native=f["imphash"],
                  native_status=f["imphash_status"],mappings=rows,checks=checks,passed=all(checks.values()))
        results.append(item)
        print(("PASS" if item["passed"] else "FAIL"),x["case"],item["candidate"] or "N/A")
    obj=dict(schema="noctistrace.clr-local-audit.v1",tool_version=version,results=results,
             note="Local regression expectations only; not PEStudio evidence.")
    if out.exists():raise ValueError("Output exists. Choose a new --output.")
    with out.open("x",encoding="utf-8") as f:json.dump(obj,f,indent=2)
    print(f"{sum(x['passed'] for x in results)}/{len(results)} local expectations met. PEStudio compatibility not tested by this command.")
    return 0 if all(x["passed"] for x in results) else 1

def hypotheses(mappings):
    if not mappings:return {}
    normalized=[canonical(r["dll"],r["function"]) for r in mappings]
    raw=[r["dll"].lower()+"."+r["function"].lower() for r in mappings]
    cases=[r["dll"]+"."+r["function"] for r in mappings]
    managed=[canonical(r["dll"],r["managed_member"] or "") for r in mappings]
    inputs={"first_normalized":normalized[0],"last_normalized":normalized[-1],
            "all_ordered":",".join(normalized),"all_sorted":",".join(sorted(normalized)),
            "all_dedup_ordered":",".join(dict.fromkeys(normalized)),
            "first_keep_dll_suffix":raw[0],"all_keep_dll_suffix":",".join(raw),
            "first_case_sensitive":cases[0],"first_managed_method":managed[0]}
    return {k:md5(v) for k,v in inputs.items()}

def compare(local_path,observed_path):
    manifest={r["case"]:r for r in json.loads(MANIFEST.read_text())["fixtures"]}
    audit=json.loads(local_path.read_text())
    records=audit["results"]
    if audit.get("schema")!="noctistrace.clr-local-audit.v1" or len(records)!=len(manifest):
        raise ValueError("Expected the complete local audit JSON.")
    local={r["case"]:r for r in records}
    if set(local)!=set(manifest) or any(r["sha256"]!=manifest[k]["sha256"] for k,r in local.items()):
        raise ValueError("Local audit identity does not match the corpus.")
    complete=all(r["passed"] for r in records)
    if not complete:raise ValueError("Local regression failures; fix before comparing.")
    with observed_path.open(encoding="utf-8-sig",newline="") as f:
        obs=list(csv.DictReader(f))
    if len(obs)!=len(manifest) or {o.get("case") for o in obs}!=set(manifest):
        raise ValueError("Observation CSV must retain all case rows (unobserved rows may be blank).")
    groups={};summaries=[]
    unverified=0
    invalid=0
    for o in obs:
        case=o["case"];r=local[case];x=manifest[case]
        status=(o.get("pestudio_status") or "").strip().upper()
        val=(o.get("pestudio_imphash") or "").strip().lower()
        version=(o.get("pestudio_version") or "").strip()
        actual=(o.get("pestudio_sha256") or "").strip().lower()
        if not status and not val and not version and not actual:
            print("PENDING",case);unverified+=1;continue
        if (o.get("file")!=x["file"] or o.get("sha256_expected")!=x["sha256"] or
            not SHA256.fullmatch(actual) or actual!=x["sha256"] or not VERSION.fullmatch(version) or
            status not in ("HASH","N/A","ERROR") or (status=="HASH" and not MD5.fullmatch(val)) or
            (status!="HASH" and val)):
            print("INVALID_REFERENCE",case,"— SHA-256, version, status or digest mismatch");invalid+=1;continue
        # Manual observation provenance is not cryptographically authenticated;
        # SHA-256 binding checks that the reported reference is for the expected fixture.
        group=groups.setdefault(version,dict(eligible_hash=0,match=0,mismatch=0,na=0,error=0,outside=0,
                                             possible_hypotheses=None,informative=0))
        matches=[k for k,v in hypotheses(r["mappings"]).items() if status=="HASH" and v==val]
        if not x["eligible"]:
            state="OUTSIDE_PROFILE"
            group["outside"]+=1
        elif status=="ERROR":
            state="REFERENCE_ERROR";group["error"]+=1
        elif status=="N/A":
            state="REFERENCE_NA";group["na"]+=1
        else:
            group["eligible_hash"]+=1
            state="MATCH" if r["candidate"]==val else "MISMATCH"
            group["match" if state=="MATCH" else "mismatch"]+=1
            g=group["possible_hypotheses"]
            group["possible_hypotheses"]=set(matches) if g is None else g&set(matches)
            if len(set(hypotheses(r["mappings"]).values()))>1:
                group["informative"]+=1
        print(state,case,f"| PEStudio {version} | {val or status}",f"| matching hypotheses: {', '.join(matches) or 'none'}")
    print("\nReference summary by PEStudio version:")
    if not groups:print("No verified-by-SHA reference observations yet.")
    for version,g in sorted(groups.items()):
        print(f"{version}: {g['match']}/{g['eligible_hash']} matching eligible digests; {g['mismatch']} mismatches; "
              f"{g['na']} eligible N/A; {g['error']} eligible errors; {g['outside']} outside profile; "
              f"{g['informative']} differentiating eligible digest observations")
        print("  Hypotheses surviving all eligible digest observations: "+(", ".join(sorted(g["possible_hypotheses"] or [])) or "none"))
    print(f"Pending {unverified}; invalid {invalid}. No universal PEStudio compatibility claim.")
    return 1 if invalid or any(g["mismatch"] or g["na"] for g in groups.values()) else 2 if unverified or not groups or any(g["error"] for g in groups.values()) else 0

def probe(path,tool,version,reference_sha,reference_hash,reference_na):
    command=shlex.split(tool)
    if not command:raise ValueError("Missing NoctisTrace command.")
    tool_version=run_tool(command,["--version"]).strip()
    r=json.loads(run_tool(command,["--cli",str(path),"--json","-"]))
    f=r["file"]
    rows=[{k:y.get(k) for k in ("row","dll","function","managed_member")} for y in r["dotnet_pinvoke"]]
    result=dict(tool_version=tool_version,sha256=f["sha256"],metadata_status=r["dotnet"]["status"],
                native_imphash=f["imphash"],clr_candidate=f["pestudio_imphash_candidate"],
                candidate_input=f["pestudio_imphash_input"],candidate_status=f["pestudio_imphash_status"],
                pinvoke_hash=f["pinvoke_hash"],mappings=rows,hypotheses=hypotheses(rows))
    if reference_hash is not None or reference_na or reference_sha or version:
        if (not version or not VERSION.fullmatch(version) or not reference_sha or
            reference_sha.lower()!=f["sha256"] or (reference_na and reference_hash is not None) or
            (not reference_na and (not reference_hash or not MD5.fullmatch(reference_hash.lower())))):
            raise ValueError("Reference requires PEStudio version, matching SHA-256 and either valid MD5 or --reference-na.")
        value=reference_hash.lower() if reference_hash else ""
        status=("OUTSIDE_PROFILE" if not result["clr_candidate"] else
                "REFERENCE_NA" if reference_na else
                "MATCH" if result["clr_candidate"]==value else "MISMATCH")
        result.update(pestudio_version=version,pestudio_sha256=reference_sha.lower(),pestudio_imphash=value,
                      comparison=status,matching_hypotheses=[k for k,v in result["hypotheses"].items() if v==value],
                      note="Manual SHA-bound observation, not universal compatibility.")
    else:
        result["comparison"]="PENDING_REFERENCE"
    print(json.dumps(result,indent=2,ensure_ascii=False))
    return 0 if result["comparison"]=="MATCH" else 2 if result["comparison"] in ("PENDING_REFERENCE","OUTSIDE_PROFILE") else 1

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("generate",help="Generate or verify the synthetic fixtures without overwriting observations.")
    run=sub.add_parser("run",help="Check local CLR regression expectations.")
    run.add_argument("--tool",default="noctistrace",help='Executable or quoted command, e.g. "python3 /path/noctistrace.py"')
    run.add_argument("--output",type=Path,default=HOME/"local-audit.json")
    c=sub.add_parser("compare",help="Compare manually observed PEStudio hashes; report mismatches and pending.")
    c.add_argument("--local",type=Path,default=HOME/"local-audit.json")
    c.add_argument("--observations",type=Path,default=REFERENCES)
    single=sub.add_parser("probe",help="Inspect an authorized real PE and optionally compare a SHA-bound PEStudio observation.")
    single.add_argument("file",type=Path)
    single.add_argument("--tool",default="noctistrace")
    single.add_argument("--pestudio-version")
    single.add_argument("--reference-sha256")
    ref=single.add_mutually_exclusive_group()
    ref.add_argument("--reference-imphash")
    ref.add_argument("--reference-na",action="store_true")
    a=p.parse_args()
    try:
        if a.cmd=="generate":generate();return 0
        if a.cmd=="run":return run_corpus(a.tool,a.output)
        if a.cmd=="probe":return probe(a.file,a.tool,a.pestudio_version,a.reference_sha256,a.reference_imphash,a.reference_na)
        return compare(a.local,a.observations)
    except (ValueError,OSError,RuntimeError,KeyError,subprocess.TimeoutExpired) as exc:
        print(f"Validation error: {exc}",file=sys.stderr);return 1

if __name__=="__main__":raise SystemExit(main())
