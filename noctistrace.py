#!/usr/bin/env python3
"""NoctisTrace native Linux desktop UI and command line."""
from __future__ import annotations
import argparse, json, csv, html, sys, os, subprocess, threading, queue, webbrowser
from pathlib import Path
from pe_engine import analyze, PEError, hx, audit_imphash_file, clr_candidate_file, pinvoke_hash_file, CLR_COMPAT_LABEL, CLR_COMPAT_SCOPE
from triage_engine import compare_analyses, validate_reference_hash
from advanced_engine import (address_candidates, disassemble_bytes, verified_sample, find_bytes,
    batch_scan, ioc_export, binary_comparison_text)

VERSION="1.2.0"
NAME="NoctisTrace"
SPECS={
 "Integrity":("integrity",["field","value","note"]),
 "Rich Header":("rich_header",["field","value","note"]),
 "Rich Records":("rich_entries",["product_id","build","count","compid"]),
 "Compiler evidence":("compiler_evidence",["field","value","note"]),
 "Load Config":("load_config",["field","value","note"]),
 "Mitigations":("mitigations",["field","value","note"]),
 "Relocation summary":("relocation_summary",["field","value","note"]),
 "Base Relocations":("relocations",["block_rva","target_rva","type","offset","status","adjustment"]),
 "Disassembly":("disassembly",["va","rva","offset","bytes","mnemonic","operands"]),
 "ATT&CK candidates":("attack_mapping",["technique","source","confidence","evidence","interpretation"]),
 "Indicators":("indicators",["level","title","evidence","meaning"]),
 "Packing":("packing_evidence",["signal","level","evidence","offset","packer","group"]),
 "Capabilities":("capabilities",["capability","confidence","technique","evidence","interpretation"]),
 "Entropy map":("entropy_map",["offset","size","region","entropy","band"]),
 "Layout checks":("layout_checks",["check","level","evidence"]),
 "Reference checks":("reference_checks",["check","internal","pefile","status"]),
 "Libraries":("libraries",["library","normal","delay","pinvoke","unique_functions","interesting"]),
 "Payloads":("payloads",["source","offset","size","format","entropy","sha256","scope"]),
 "YARA matches":("yara_matches",["rule","namespace","tags","description","matches"]),
 "Sections":("sections",["name","rva","virtual_size","raw_offset","raw_size","entropy","permissions","entry_point","sha256","md5","hash_scope","characteristics"]),
 "Imports":("imports",["dll","function","resolved_name","ordinal","hint","thunk_rva","kind","category","technique"]),
 "Exports":("exports",["ordinal","name","rva","forwarder"]),
 ".NET Overview":("dotnet_header",["field","value"]),
 ".NET P/Invoke":("dotnet_pinvoke",["row","dll","function","managed_member","flags","category","technique"]),
 ".NET Assemblies":("dotnet_assemblies",["kind","name","version","culture"]),
 ".NET Modules":("dotnet_modules",["kind","name","mvid"]),
 ".NET Types":("dotnet_types",["kind","token","name","namespace"]),
 ".NET Methods":("dotnet_methods",["kind","token","owner","name","rva","pinvoke"]),
 ".NET Streams":("dotnet_streams",["name","offset","size"]),
 ".NET User strings":("dotnet_user_strings",["token","offset","length","text"]),
 ".NET Tables":("dotnet_tables",["table","number","rows","row_size"]),
 "Resources":("resources",["type","name","language","rva","size","file_offset","content_type","entropy","sha256","codepage","content"]),
 "Version info":("version_info",["field","value","source"]),
 "Embedded PE":("embedded_pe",["offset","location","machine","format","sections"]),
 "Strings":("strings",["offset","encoding","length","text"]),
 "IOCs":("iocs",["type","defanged","value","offset","region","encoding","context","occurrences"]),
 "Directories":("directories",["name","address","size","present"]),
 "Debug":("debug",["type","timestamp","size","file_offset","detail"]),
 "Certificates":("certificates",["offset","length","revision","type","sha256","verification"]),
 "TLS":("tls",["field","value"]),
}
def validation_engine_rows(audit):
    """Shared engine provenance for CLI, GUI and reports; also accepts older results."""
    rows=[]
    for key,label in (("primary","pefile"),("yara","YARA"),("lief","LIEF (PEFILE)")):
        engine=audit.get(key) or {}
        if not engine:continue
        rows.append(dict(engine=label,version=engine.get("version") or "Unavailable",
                         digest=engine.get("value") or "N/A",parsed_count=engine.get("parsed_count"),
                         comparison=engine.get("comparison","PRIMARY" if key=="primary" else "Unknown"),
                         detail=engine.get("detail") or engine.get("status","Unavailable")))
    return rows

def validation_engine_lines(audit):
    lines=[]
    for row in validation_engine_rows(audit):
        count=row["parsed_count"]
        count_text=f" | {count} parsed imports" if count is not None else ""
        value=row["digest"] if row["digest"]!="N/A" else row["detail"]
        lines.append(f'{row["engine"]} {row["version"]}: {value}{count_text} | {row["comparison"]}')
    matching=audit.get("matching_engines")
    if matching is not None:
        lines.append("Matching digest engines: "+(", ".join(matching) if matching else "None"))
    return lines

def packing_context_lines(packing):
    lines=[]
    if packing.get("high_overall_entropy"):
        lines.append(f'High overall entropy: {packing["overall_entropy"]:.3f}/8')
    sections=packing.get("high_entropy_sections",[])
    if sections:
        names=", ".join(f'{x["name"]}: {x["entropy"]:.3f}/8 ({x["permissions"]})' for x in sections[:8])
        if len(sections)>8:names+=f" (+{len(sections)-8} more)"
        lines.append("High-entropy sections: "+names)
    if packing.get("embedded_pe_headers"):
        lines.append(f'Embedded PE headers: {packing["embedded_pe_headers"]}')
    if packing.get("entropy_incomplete_sections"):
        lines.append("Incomplete section entropy: "+", ".join(packing["entropy_incomplete_sections"][:8]))
    return lines

def write_report(result,dest):
    """Self-contained HTML; all untrusted file-derived content is escaped."""
    e=lambda x:html.escape(str(x))
    def table(rows,cols,limit=10000):
        head=''.join(f'<th>{e(c.replace("_"," ").title())}</th>' for c in cols)
        body=''.join('<tr>'+''.join(f'<td>{e(row.get(c,""))}</td>' for c in cols)+'</tr>' for row in rows[:limit])
        return f'<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'+ (f'<p>Showing {limit:,} of {len(rows):,}; export JSON for all extracted records.</p>' if len(rows)>limit else '')
    def kv(d):return table([{"field":k,"value":v} for k,v in d.items()],["field","value"])
    body='<h1>NoctisTrace · Static analysis report</h1><p>Offline analysis. Indicators are heuristics, not a malware verdict. Digital signature trust was not verified.</p>'
    body+=f'<h2>File</h2>{kv(result["file"])}<h2>Headers</h2>{kv(result["header"])}<h2>Overlay</h2>{kv(result["overlay"])}<h2>Packing</h2>{kv(result["packing"])}<h2>Entropy profile</h2>{kv(result["entropy_profile"])}<h2>YARA status</h2><p>{e(result["yara_status"])}</p>'
    if result["file"].get("pestudio_imphash_candidate"):
        body+="<h2>"+e(CLR_COMPAT_LABEL)+"</h2>"+kv(dict(digest=result["file"]["pestudio_imphash_candidate"],normalized_input=result["file"]["pestudio_imphash_input"],validation_scope=CLR_COMPAT_SCOPE,note="Not native IMPHASH; low discriminatory value."))
    ctx=result.get("imphash_context",{})
    if ctx:
        body+="<h2>IMPHASH reliability context</h2>"+kv({k:v for k,v in ctx.items() if k!="reasons"})+table(ctx["reasons"],["code","detail"])
    v=result.get("imphash_validation",{})
    if v:
        primary=v["primary"]
        body+="<h2>Native IMPHASH cross-validation</h2>"+kv(dict(status=v["status"],coverage=v["coverage"],ordered_sequence=v["ordered_sequence_status"],primary_profile=primary["profile"],matching_engines=", ".join(v.get("matching_engines",[])),internal_count=v["internal_count"],limitations="; ".join(v["limitations"]),note=v["note"]))
        body+=table(validation_engine_rows(v),["engine","version","digest","parsed_count","comparison","detail"])
        body+="<h3>Exact normalized pefile input</h3><p style='overflow-wrap:anywhere'>"+e(primary["normalized_input"] or "Unavailable")+"</p>"
        body+=table(primary["rows"],["index","dll","symbol","ordinal","resolution","normalized","alternate_normalized"],1000)
        if primary.get("ordinal_alternate"):body+="<h3>Diagnostic ordinal profile (not primary)</h3>"+kv(primary["ordinal_alternate"])
    fuzzy=result.get("fuzzy_hashes",{})
    if fuzzy:
        body+="<h2>Optional fuzzy fingerprints</h2>"+table([dict(algorithm=k.upper(),**v) for k,v in fuzzy.items()],["algorithm","value","status"])
    body+="<h2>Entry-point disassembly status</h2><p>"+e(result.get("disassembly_status","Unavailable"))+"</p>"
    for title,(key,cols) in SPECS.items():
        if key.startswith("dotnet_") and not result["dotnet"]["present"]:continue
        body+=f'<h2>{e(title)} ({len(result[key]):,})</h2>'+table(result[key],cols,1000 if key=="strings" else 10000)
    Path(dest).write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NoctisTrace report</title><style>body{font:15px system-ui,sans-serif;color:#17243a;max-width:1500px;margin:42px auto;padding:0 28px}h1,h2{color:#16486b}table{border-collapse:collapse;width:100%;table-layout:auto}th,td{text-align:left;border-bottom:1px solid #dce5ec;padding:8px;overflow-wrap:anywhere;word-break:break-word}th{background:#e5eef5}td{max-width:500px;vertical-align:top}tr:nth-child(even){background:#f5f8fa}</style>'+body+'</html>',encoding='utf-8')
def summary(r):
    f=r["file"];h=r["header"]
    imp=f["imphash"] or ("N/A — "+f["imphash_status"].removeprefix("N/A — "))
    lines=[f'{NAME} {VERSION} — Static PE analysis',f'File: {f["name"]}',f'SHA-256: {f["sha256"]}',f'MD5: {f["md5"]}',f'IMPHASH: {imp}',f'Architecture: {h["machine"]} / {h["format"]}',f'Entropy: {f["entropy"]}/8',f'Sections: {len(r["sections"])} | Imports: {len(r["imports"])} | Exports: {len(r["exports"])} | Strings: {len(r["strings"])} | IOCs: {len(r["iocs"])}','', 'Indicators (heuristics only):']
    if r["dotnet"]["present"]:
        m=r["dotnet"]
        managed=[f'P/Invoke hash (CLR; not native IMPHASH): {m["pinvoke_hash"] or m["pinvoke_hash_status"]}',f'CLR: {m.get("metadata_version","Unavailable")} | {len(r["dotnet_pinvoke"])} P/Invoke declarations | {len(r["dotnet_assemblies"])} assemblies/references']
        if f["pestudio_imphash_candidate"]:
            managed=[f'{CLR_COMPAT_LABEL}: {f["pestudio_imphash_candidate"]}',f'Compatibility input: MD5({f["pestudio_imphash_input"]})',f'CLR validation scope: {CLR_COMPAT_SCOPE}']+managed
        lines[5:5]=managed
    lines[-2:-2]=[f'Packing: {r["packing"]["status"]} | {r["packing"]["packer_hints"] or "No known marker names"}',f'Capabilities: {len(r["capabilities"])} | Payload/overlay observations: {len(r["payloads"])} | EXPHASH: {f["exphash"] or "N/A"}',f'YARA: {r["yara_status"]}']
    lines[-4:-4]=["  "+x for x in packing_context_lines(r["packing"])]
    audit=r.get("imphash_validation",{})
    if audit:
        primary=audit["primary"]
        lines[-2:-2]=[f'IMPHASH cross-validation: {audit["status"]} | {audit["coverage"]}']+["  "+x for x in validation_engine_lines(audit)]+[f'  Ordered input: {audit["ordered_sequence_status"]}']
        if primary.get("ordinal_alternate"):
            lines[-2:-2]=[f'  Diagnostic WSOCK32 alternate: {primary["ordinal_alternate"]["value"]} (not primary)']
        for limitation in audit["limitations"][:4]:lines[-2:-2]=["  - "+limitation]
    context=r.get("imphash_context",{})
    if context:
        lines[-2:-2]=[f'IMPHASH context: {context["label"]} | {context["unique_normal_imports"]} unique normal imports']+[f'  - {x["detail"]}' for x in context["reasons"] if x["code"]!="interpretation"]
    for alg,fp in r.get("fuzzy_hashes",{}).items():
        lines[-2:-2]=[f'{alg.upper()}: {fp["value"] or fp["status"]}']
    if "integrity" in r:
        lines[-2:-2]=[
            f'Authentihash SHA-256: {f["authentihash_sha256"] or "N/A"} | {f["authentihash_status"]}',
            f'Rich Header MD5 (decoded profile): {f["rich_header_md5"] or "N/A"}',
            f'PE checksum: {f["pe_checksum_status"]}',
            f'ATT&CK candidates: {len(r["attack_mapping"])} | Relocations: {len(r["relocations"])}',
            f'Disassembly: {len(r["disassembly"])} rows | {r["disassembly_status"]}']
    lines += [f'[{x["level"]}] {x["title"]} — {x["evidence"]}' for x in r["indicators"]]
    return '\n'.join(lines)+'\n'
def comparison_summary(r):
    lines=[f'{NAME} {VERSION} — Static sample comparison']
    for side in ("left","right"):
        x=r[side]
        lines += [f'{side.title()}: {x["name"]} ({x["sha256"]})',f'  Packing: {x.get("packing",{}).get("status","Unknown")} | IMPHASH context: {x.get("imphash_context",{}).get("label","Unknown")}',f'  IMPHASH validation: {x.get("imphash_validation",{}).get("status","Unavailable")}']
        lines.extend("  "+line for line in validation_engine_lines(x.get("imphash_validation",{})))
    states=r.get("fingerprint_states",{})
    lines += [f'SHA-256: {states.get("sha256","Unknown")} | native IMPHASH: {states.get("native_imphash","Unknown")} | P/Invoke: {states.get("pinvoke_hash","Unknown")}',""]
    for w in r.get("warnings",[]):lines.append(f'[{w["level"]}] {w["detail"]}')
    for x in r.get("fuzzy_metrics",[]):
        v=x["value"] if x["value"] is not None else x["status"]
        lines.append(f'{x["metric"]}: {v} — {x["interpretation"]}')
    lines += [r["note"],""]
    for x in r["metrics"]:
        v=x["jaccard_percent"];metric="N/A" if v is None else f"{v:.2f}%"
        lines.append(f'{x["metric"]}: {metric} similarity | common {x["common"] if x["common"] is not None else "N/A"} | left only {x["only_left"] if x["only_left"] is not None else "N/A"} | right only {x["only_right"] if x["only_right"] is not None else "N/A"}'+(" | "+x["comparison_note"] if x.get("comparison_note") else ""))
    if r.get("binary_comparison"):
        lines.extend(["",binary_comparison_text(r["binary_comparison"])])
    return "\n".join(lines)+"\n"

def write_comparison_report(r,dest):
    esc=lambda v:html.escape(str(v))
    body='<h1>Static sample comparison</h1><pre>'+esc(comparison_summary(r))+'</pre>'
    for x in r["metrics"]:
        body+='<h2>'+esc(x["metric"])+'</h2><p>Shared examples: '+esc(", ".join(x["examples_common"]))+'</p><p>Left only: '+esc(", ".join(x["examples_left"]))+'</p><p>Right only: '+esc(", ".join(x["examples_right"]))+'</p>'
    Path(dest).write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NoctisTrace comparison</title><style>body{font:16px system-ui,sans-serif;max-width:1000px;margin:40px auto;padding:0 20px;color:#17243a;overflow-wrap:anywhere}pre{white-space:pre-wrap;background:#edf4f8;padding:16px}</style>'+body+"</html>",encoding="utf-8")

def gui(initial=None, *, _exercise=None):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    class App:
        # Tactical cyberpunk analyst palette: graphite, cyan, cobalt and semantic severity.
        PALETTES={
            "dark":dict(BG="#070D17",PANEL="#101A29",NAV="#0B1420",BORDER="#294052",
                        TXT="#E9F5FA",MUTED="#94ADBF",ACC="#43D7F5",BLUE="#163D50",
                        VIOLET="#77A7FF",PINK="#53C6D5",WARN="#FFC06A",DANGER="#FF7D90",ALT="#142333",TRACK="#1B3448",INK="#081B25"),
            "light":dict(BG="#E9F0F5",PANEL="#FFFFFF",NAV="#DDE8F0",BORDER="#BECEDB",
                         TXT="#14283E",MUTED="#48617C",ACC="#086887",BLUE="#D1E8F0",
                         VIOLET="#345FA9",PINK="#007D8C",WARN="#8D5100",DANGER="#A21F37",ALT="#EDF5F8",TRACK="#DCE9F0",INK="#FFFFFF")
        }
        GROUPS=[
            ("THREAT TRIAGE",["Overview","Indicators","Capabilities","ATT&CK candidates","Packing","Entropy map","IOCs","YARA matches"]),
            ("BINARY STRUCTURE",["Headers","Sections","Libraries","Imports","Exports","Resources","Payloads","Embedded PE","Directories","Debug","Certificates","TLS","Overlay","Version info","Layout checks","Reference checks"]),
            ("MANAGED / CLR",[".NET Overview",".NET P/Invoke",".NET Assemblies",".NET Modules",".NET Types",".NET Methods",".NET Streams",".NET User strings",".NET Tables"]),
            ("EVIDENCE",["Strings","Hex preview","Address converter","Disassembly"]),
            ("ADVANCED PE",["Integrity","Rich Header","Rich Records","Compiler evidence","Load Config","Mitigations","Relocation summary","Base Relocations"])
        ]
        def __init__(self,root):
            import tkinter.font as tkfont
            self.root=root;self.data=None;self.path=None;self.rule_path=None
            self.compare_messages=queue.Queue();self.compare_busy=False;self.theme="dark";self.job=0
            self.messages=queue.Queue();self.current="Overview";self.sort_key=None;self.reverse=False
            self.rows=[];self.cols=[];self.filtered=[];self.page=0;self.page_size=1000;self.hex_offset=0;self.batch_busy=False
            self.filter_job=None;self.analysis_minimum=5;self.busy=False;self.analysis_failed=False
            self.apply_palette()
            families=set(tkfont.families(root))
            self.ui_font=next((n for n in ("Inter","Noto Sans","DejaVu Sans","Liberation Sans") if n in families),tkfont.nametofont("TkDefaultFont").actual("family"))
            self.mono_font=next((n for n in ("JetBrains Mono","DejaVu Sans Mono","Liberation Mono") if n in families),tkfont.nametofont("TkFixedFont").actual("family"))
            root.title(f"{NAME} — Malware triage & threat hunting")
            try:
                self.app_icon=tk.PhotoImage(file=str(Path(__file__).resolve().parent/"assets"/"noctistrace.png"))
                root.iconphoto(True,self.app_icon)
                self.logo=tk.PhotoImage(file=str(Path(__file__).resolve().parent/"assets"/"noctistrace-56.png"))
                self.welcome_logo=tk.PhotoImage(file=str(Path(__file__).resolve().parent/"assets"/"noctistrace-128.png"))
            except (tk.TclError,OSError):self.logo=None;self.welcome_logo=None
            root.geometry(f"{max(1010,min(1440,root.winfo_screenwidth()-40))}x{max(620,min(900,root.winfo_screenheight()-50))}");root.minsize(1010,620);root.configure(bg=self.BG)
            self.style=ttk.Style(root);self.style.theme_use("clam");self.setup_styles()
            self.main=ttk.Frame(root);self.main.pack(fill="both",expand=True)
            self.top=ttk.Frame(self.main,style="Panel.TFrame",padding=(18,10));self.top.pack(fill="x")
            if self.logo:ttk.Label(self.top,image=self.logo,style="Panel.TLabel").pack(side="left",padx=(0,10))
            brand=ttk.Frame(self.top,style="Panel.TFrame");brand.pack(side="left")
            ttk.Label(brand,text="NOCTISTRACE",style="Brand.TLabel").pack(anchor="w")
            ttk.Label(brand,text="THREAT HUNTING  /  MALWARE TRIAGE",style="Eyebrow.TLabel").pack(anchor="w")
            ttk.Button(self.top,text="＋ Analyze sample",style="Accent.TButton",command=self.open_file).pack(side="right")
            self.theme_button=ttk.Button(self.top,text="Light mode",command=self.toggle_theme);self.theme_button.pack(side="right",padx=(0,8))
            for text,cmd in [("Export",self.export_menu),("Compare",self.open_compare),("YARA",self.choose_yara),("Batch",self.open_batch)]:
                ttk.Button(self.top,text=text,command=cmd).pack(side="right",padx=(0,8))
            ttk.Frame(self.main,style="Accent.TFrame",height=2).pack(fill="x")
            self.fileline=ttk.Frame(self.main,padding=(22,11));self.fileline.pack(fill="x")
            self.filename=tk.StringVar(value="No file selected")
            self.subtitle=tk.StringVar(value="Select a Windows EXE, DLL or driver to begin.")
            self.phase=tk.StringVar(value="READY")
            self.phase_label=ttk.Label(self.fileline,textvariable=self.phase,style="State.TLabel",padding=(12,7))
            self.phase_label.pack(side="right",padx=(10,0))
            filebox=ttk.Frame(self.fileline);filebox.pack(side="left",fill="x",expand=True)
            ttk.Label(filebox,textvariable=self.filename,style="File.TLabel").pack(anchor="w")
            ttk.Label(filebox,textvariable=self.subtitle,style="Muted.TLabel").pack(anchor="w",pady=(3,0))
            self.body=ttk.Panedwindow(self.main,orient="horizontal");self.body.pack(fill="both",expand=True,padx=(14,14),pady=(0,8))
            self.nav=ttk.Frame(self.body,style="Nav.TFrame",padding=(10,10));self.body.add(self.nav,weight=0)
            ttk.Label(self.nav,text="HUNT WORKSPACE",style="NavTitle.TLabel").pack(anchor="w",padx=5,pady=(0,9))
            navbody=ttk.Frame(self.nav,style="Nav.TFrame");navbody.pack(fill="both",expand=True)
            self.navlist=ttk.Treeview(navbody,show="tree",columns=("count",),selectmode="browse",style="Nav.Treeview",height=10)
            self.navlist.column("#0",width=185,minwidth=155,stretch=True)
            self.navlist.column("count",width=43,minwidth=36,stretch=False,anchor="e")
            self.navlist.pack(side="left",fill="both",expand=True)
            navscroll=ttk.Scrollbar(navbody,orient="vertical",command=self.navlist.yview);navscroll.pack(side="right",fill="y")
            self.navlist.configure(yscrollcommand=navscroll.set)
            self.views=[v for _,vs in self.GROUPS for v in vs]
            self.navlist.bind("<<TreeviewSelect>>",self.nav_event)
            ttk.Frame(self.nav,style="Line.TFrame",height=1).pack(fill="x",pady=(9,8))
            ttk.Label(self.nav,text="Minimum string length",style="NavMuted.TLabel").pack(anchor="w",pady=(0,5))
            controls=ttk.Frame(self.nav,style="Nav.TFrame");controls.pack(fill="x")
            self.minimum=tk.StringVar(value="5")
            ttk.Spinbox(controls,from_=4,to=32,textvariable=self.minimum,width=5).pack(side="left")
            ttk.Button(controls,text="Re-analyze",command=self.reanalyze).pack(side="right")
            self.content=ttk.Frame(self.body,padding=(15,0,1,0));self.body.add(self.content,weight=1)
            titlebar=ttk.Frame(self.content);titlebar.pack(fill="x",pady=(0,10))
            self.heading=ttk.Label(titlebar,text="Sample triage",style="Title.TLabel");self.heading.pack(side="left")
            self.view_note=tk.StringVar(value="")
            ttk.Label(titlebar,textvariable=self.view_note,style="Muted.TLabel").pack(side="right",padx=(10,0))
            self.view=ttk.Frame(self.content);self.view.pack(fill="both",expand=True)
            self.status=tk.StringVar(value="Ready · files are never executed")
            foot=ttk.Frame(self.main,style="Nav.TFrame",padding=(18,6));foot.pack(side="bottom",fill="x",before=self.body)
            ttk.Label(foot,text="●  LOCAL / OFFLINE",style="NavAccent.TLabel").pack(side="left",padx=(0,13))
            ttk.Label(foot,textvariable=self.status,style="NavMuted.TLabel").pack(side="left",fill="x",expand=True)
            ttk.Label(foot,text=f"v{VERSION}  /  READ-ONLY",style="NavMuted.TLabel").pack(side="right",padx=(8,0))
            self.refresh_nav();self.render();self.apply_widgets()
            root.bind("<Control-o>",lambda e:self.open_file());root.bind("<Control-e>",lambda e:self.export_menu());root.bind("<Control-f>",self.focus_search)
            root.after(100,self.poll)
            if initial:root.after(120,lambda:self.start(initial))
        def apply_palette(self):
            for key,color in self.PALETTES[self.theme].items():setattr(self,key,color)
        def setup_styles(self):
            s=self.style;B=self.BG;P=self.PANEL;N=self.NAV;T=self.TXT;M=self.MUTED;A=self.ACC
            u=self.ui_font;m=self.mono_font
            s.configure(".",background=B,foreground=T,font=(u,10),bordercolor=self.BORDER,fieldbackground=P,lightcolor=self.BORDER,darkcolor=self.BORDER)
            s.configure("TFrame",background=B);s.configure("Panel.TFrame",background=P)
            s.configure("Nav.TFrame",background=N);s.configure("Line.TFrame",background=self.BORDER)
            s.configure("Accent.TFrame",background=A)
            s.configure("TLabel",background=B,foreground=T)
            for name,bg,fg,font in [
                ("Panel",P,T,(u,10)),("PanelMuted",P,M,(u,9)),("PanelAccent",P,A,(u,10,"bold")),
                ("PanelTitle",P,T,(u,12,"bold")),("Muted",B,M,(u,9)),("Sub",P,M,(m,9)),
                ("Eyebrow",P,M,(m,8,"bold")),("Brand",P,A,(u,20,"bold")),
                ("Title",B,T,(u,21,"bold")),("File",B,T,(u,14,"bold")),
                ("Value",P,A,(u,24,"bold")),("State",P,A,(m,10,"bold")),
                ("NavTitle",N,self.VIOLET,(m,10,"bold")),("NavMuted",N,M,(u,9)),("NavAccent",N,A,(m,9,"bold")),
                ("VioletValue",P,self.VIOLET,(u,24,"bold")),("PinkValue",P,self.PINK,(u,24,"bold")),
                ("NeutralValue",P,T,(u,24,"bold")),("Warn",P,self.WARN,(u,9,"bold")),
                ("Danger",P,self.DANGER,(u,9,"bold")),("Info",P,A,(u,9,"bold"))]:
                s.configure(name+".TLabel",background=bg,foreground=fg,font=font)
            s.configure("TButton",background=P,foreground=T,padding=(11,7),borderwidth=1,relief="flat",font=(u,10))
            s.map("TButton",background=[("pressed",self.TRACK),("active",self.BLUE)],foreground=[("disabled",M)],bordercolor=[("focus",A),("active",self.VIOLET)])
            s.configure("Accent.TButton",background=A,foreground=self.INK,font=(u,10,"bold"),padding=(14,8),bordercolor=A)
            s.map("Accent.TButton",background=[("pressed",self.VIOLET),("active",self.VIOLET)],foreground=[("active",self.INK)])
            s.configure("Small.TButton",padding=(8,4),font=(u,9),background=self.ALT)
            s.configure("Treeview",background=P,fieldbackground=P,foreground=T,rowheight=31,borderwidth=0,font=(u,10))
            s.map("Treeview",background=[("selected",self.BLUE)],foreground=[("selected",T)])
            s.configure("Treeview.Heading",background=self.TRACK,foreground=A,padding=(8,8),font=(u,10,"bold"),relief="flat")
            s.map("Treeview.Heading",background=[("active",self.BLUE)])
            s.configure("Nav.Treeview",background=N,fieldbackground=N,foreground=T,rowheight=26,font=(u,10),borderwidth=0,indent=12)
            s.map("Nav.Treeview",background=[("selected",self.BLUE)],foreground=[("selected",A)])
            s.configure("TEntry",fieldbackground=self.ALT,foreground=T,insertcolor=T,padding=(8,6),borderwidth=1)
            s.configure("Hash.TEntry",fieldbackground=self.ALT,foreground=A,insertcolor=T,padding=(7,4),font=(m,10))
            for name in ("TEntry","Hash.TEntry"):
                s.map(name,fieldbackground=[("readonly",self.ALT)],foreground=[("readonly",A if name=="Hash.TEntry" else T)],bordercolor=[("focus",A)])
            s.configure("TSpinbox",fieldbackground=P,foreground=T,insertcolor=T,arrowsize=12,padding=4)
            s.configure("TNotebook",background=B,bordercolor=self.BORDER,tabmargins=(0,0,0,0))
            s.configure("TNotebook.Tab",background=self.ALT,foreground=M,padding=(12,7),font=(u,10))
            s.map("TNotebook.Tab",background=[("selected",self.BLUE),("active",self.TRACK)],foreground=[("selected",A),("active",T)])
            s.configure("TPanedwindow",background=B)
            s.configure("Horizontal.TProgressbar",background=A,troughcolor=self.TRACK,bordercolor=self.BORDER,lightcolor=A,darkcolor=A)
            for orient in ("Vertical","Horizontal"):
                s.configure(orient+".TScrollbar",background=self.BORDER,troughcolor=B,borderwidth=0,arrowcolor=M,arrowsize=10)
                s.map(orient+".TScrollbar",background=[("active",A)])
        def apply_widgets(self):
            self.root.configure(bg=self.BG)
            self.navlist.tag_configure("group",foreground=self.VIOLET,font=(self.mono_font,9,"bold"))
            self.navlist.tag_configure("item",foreground=self.TXT,font=(self.ui_font,10))
        def toggle_theme(self):
            self.theme="light" if self.theme=="dark" else "dark";self.apply_palette()
            self.theme_button.configure(text="Dark mode" if self.theme=="light" else "Light mode")
            self.setup_styles();self.apply_widgets();self.render()
        def refresh_nav(self):
            expanded={i:self.navlist.item(i,"open") for i in self.navlist.get_children()}
            self.navlist.delete(*self.navlist.get_children())
            for number,(group,views) in enumerate(self.GROUPS):
                group_id="group"+str(number)
                # Leave the managed/artifact groups collapsible, with triage immediately visible.
                self.navlist.insert("","end",iid=group_id,text=group,open=expanded.get(group_id,number in (0,3)),tags=("group",))
                for name in views:
                    count=f"{len(self.data[SPECS[name][0]]):,}" if self.data and name in SPECS else ""
                    self.navlist.insert(group_id,"end",iid=name,text=name,values=(count,),tags=("item",))
            self.navlist.selection_set(self.current);self.navlist.focus(self.current);self.navlist.see(self.current)
            if self.current=="Overview":self.navlist.yview_moveto(0)
        def navigate(self,name):
            if name not in self.views:return
            self.current=name;self.navlist.selection_set(name);self.navlist.focus(name);self.navlist.see(name);self.render()
        def nav_event(self,event=None):
            ids=self.navlist.selection()
            if ids and ids[0] in self.views and ids[0]!=self.current:
                self.current=ids[0];self.render()
        def open_file(self):
            p=filedialog.askopenfilename(title="Select PE file",filetypes=[("Windows executable / library","*.exe *.dll *.sys *.ocx *.cpl *.scr *.efi"),("All files","*")])
            if p:self.start(p)
        def choose_yara(self):
            if self.rule_path:
                answer=messagebox.askyesnocancel("YARA rules","Change the selected rule file?\nYes: choose another file.\nNo: disable YARA.")
                if answer is None:return
                if not answer:
                    self.rule_path=None
                    if self.path:self.start(self.path)
                    return
            p=filedialog.askopenfilename(title="Select local YARA source rule",filetypes=[("YARA rules","*.yar *.yara"),("All files","*")])
            if p:
                self.rule_path=p
                if self.path:self.start(self.path)
                else:self.status.set("YARA rules selected. Open a PE to scan.")
        def fingerprint_dialog(self):
            if not self.data:return
            d=self.data;ctx=d["imphash_context"]
            win=tk.Toplevel(self.root);win.title("IMPHASH reliability context");win.geometry("760x480")
            shell=ttk.Frame(win,padding=16);shell.pack(fill="both",expand=True)
            ttk.Label(shell,text=ctx["label"],style="Title.TLabel").pack(anchor="w")
            ttk.Label(shell,text=f'{ctx["unique_normal_imports"]} unique normal imports · {ctx["native_import_libraries"]} libraries · {ctx["packing_status"]}',style="Muted.TLabel",wraplength=690).pack(anchor="w",pady=(5,12))
            wrap=ttk.Frame(shell);wrap.pack(fill="both",expand=True)
            t=tk.Text(wrap,wrap="word",bg=self.PANEL,fg=self.TXT,padx=14,pady=12,relief="flat",font=(self.ui_font,10))
            sy=ttk.Scrollbar(wrap,orient="vertical",command=t.yview);sy.pack(side="right",fill="y");t.configure(yscrollcommand=sy.set);t.pack(fill="both",expand=True)
            v=d.get("imphash_validation",{})
            p=v.get("primary",{})
            text=f'NATIVE IMPHASH VALIDATION: {v.get("status","Unavailable")}\nCoverage: {v.get("coverage","Unknown")}\nOrdered sequence: {v.get("ordered_sequence_status","Unknown")}\n\n'
            text+="\n".join(validation_engine_lines(v))+f'\nInternal parser: {v.get("internal_count")} imports\n'
            text+="\n"+v.get("note","")+"\n\n"+"\n".join(v.get("limitations",[]))
            text+="\n\nIMPHASH correlation context\n"+"\n\n".join(x["detail"] for x in ctx["reasons"])
            text+="\n\nExact normalized pefile input\n"+(p.get("normalized_input") or "Unavailable")
            if p.get("ordinal_alternate"):
                alt=p["ordinal_alternate"];text+="\n\nDiagnostic ordinal alternate (not primary): "+alt["value"]+"\n"+alt["note"]
            rows=[r for r in p.get("rows",[]) if r.get("ordinal") is not None]
            if rows:text+="\n\nOrdinal resolution\n"+"\n".join(f'{r["dll"]} ordinal {r["ordinal"]} → {r["symbol"]} ({r["resolution"]})' for r in rows[:1000])
            f=d["file"]
            if f.get("pestudio_imphash_candidate"):text+="\n\n"+CLR_COMPAT_LABEL+" (not native IMPHASH): "+f["pestudio_imphash_candidate"]+"\nMD5("+f["pestudio_imphash_input"]+")\n"+CLR_COMPAT_SCOPE
            text+="\n\nOptional whole-file fuzzy fingerprints\n"+"\n".join(k.upper()+": "+(v["value"] or v["status"]) for k,v in d.get("fuzzy_hashes",{}).items())
            t.insert("1.0",text);t.configure(state="disabled")
            ttk.Button(shell,text="Copy context",command=lambda:self.copy(text)).pack(anchor="e",pady=(8,0))
            return win
        def open_batch(self):
            if self.batch_busy:messagebox.showinfo("Batch","A batch scan is already running.");return
            folder=filedialog.askdirectory(title="Choose a directory of PE samples")
            if not folder:return
            recursive=messagebox.askyesno("Batch","Include subdirectories? Symlinks are skipped.")
            rules=self.rule_path
            win=tk.Toplevel(self.root);win.title("NoctisTrace · Batch triage");win.geometry("1040x550");win.configure(bg=self.BG)
            wrap=ttk.Frame(win,padding=14);wrap.pack(fill="both",expand=True)
            status=tk.StringVar(value="Inspecting local PE candidates…")
            ttk.Label(wrap,textvariable=status,style="Muted.TLabel").pack(anchor="w",pady=(0,8))
            bar=ttk.Frame(wrap);bar.pack(side="bottom",fill="x")
            cols=("path","status","imphash","packing","iocs","error")
            table=ttk.Treeview(wrap,columns=cols,show="headings")
            for c,w in zip(cols,(260,100,240,170,60,180)):
                table.heading(c,text=c.upper());table.column(c,width=w)
            y=ttk.Scrollbar(wrap,orient="vertical",command=table.yview);x=ttk.Scrollbar(wrap,orient="horizontal",command=table.xview)
            table.configure(yscrollcommand=y.set,xscrollcommand=x.set);y.pack(side="right",fill="y");x.pack(side="bottom",fill="x");table.pack(fill="both",expand=True)
            cancel=threading.Event();messages=queue.Queue();self.batch_busy=True;result={}
            ttk.Button(bar,text="Cancel",command=cancel.set).pack(side="left",pady=6)
            def save():
                p=filedialog.asksaveasfilename(parent=win,defaultextension=".json",filetypes=[("JSON","*.json")])
                if not p:return
                try:
                    with open(p,"x",encoding="utf-8") as f:json.dump(result,f,indent=2,ensure_ascii=False)
                except OSError as exc:messagebox.showerror("Export","Choose a new filename: "+str(exc),parent=win)
            save_button=ttk.Button(bar,text="Export JSON",command=save,state="disabled");save_button.pack(side="right")
            def worker():
                try:messages.put(("done",batch_scan(folder,analyze,self.analysis_minimum,rules,recursive,progress=lambda n:messages.put(("progress",n)),cancelled=cancel.is_set)))
                except Exception as exc:messages.put(("error",str(exc)))
            def poll_batch():
                while True:
                    try:kind,payload=messages.get_nowait()
                    except queue.Empty:break
                    if kind=="progress":
                        if win.winfo_exists():status.set(f"Inspected {payload} candidate(s)…")
                    else:
                        self.batch_busy=False
                        if not win.winfo_exists():return
                        if kind=="error":status.set(payload);return
                        result.update(payload)
                        for r in result["results"]:table.insert("","end",values=[r.get(c,"") for c in cols])
                        status.set(f'{len(result["results"])} result(s) · {result["non_pe_skipped"]} non-PE skipped · '+("Cancelled" if result["cancelled"] else "Limit reached" if result["limit_reached"] else "Completed"))
                        save_button.configure(state="normal");return
                self.root.after(120,poll_batch)
            win.protocol("WM_DELETE_WINDOW",lambda:(cancel.set(),win.destroy()))
            threading.Thread(target=worker,daemon=True).start();self.root.after(100,poll_batch)
        def open_compare(self):
            if not self.data or self.compare_busy:
                messagebox.showinfo("Compare","Analyze a sample first, or wait for an ongoing comparison.")
                return
            other=filedialog.askopenfilename(title="Select second PE file")
            if not other:return
            left=self.data;left_path=left["file"]["path"];rules=self.rule_path;minimum=self.analysis_minimum
            self.compare_busy=True;self.status.set("Comparing two samples — offline")
            def worker():
                try:
                    right=analyze(other,minimum,yara_rules=rules)
                    self.compare_messages.put((compare_analyses(left,right),left_path,other,None))
                except Exception as exc:self.compare_messages.put((None,left_path,other,str(exc)))
            threading.Thread(target=worker,daemon=True).start()
        def show_comparison(self,data,left,right):
            win=tk.Toplevel(self.root);win.title("NoctisTrace · Sample comparison");win.geometry("1140x760");win.minsize(850,590);win.configure(bg=self.BG)
            frame=ttk.Frame(win,padding=16);frame.pack(fill='both',expand=True)
            top=ttk.Frame(frame);top.pack(fill="x",pady=(0,8))
            ttk.Label(top,text="Sample comparison",style="Title.TLabel").pack(side="left")
            ttk.Label(top,text="STATIC EVIDENCE · OFFLINE",style="Muted.TLabel").pack(side="right")
            columns=ttk.Frame(frame);columns.pack(fill="x")
            for i,side in enumerate(("left","right")):
                v=data[side];ctx=v["imphash_context"]
                box=ttk.Frame(columns,style="Panel.TFrame",padding=12);box.grid(row=0,column=i,sticky="nsew",padx=(0,5) if i==0 else (5,0))
                columns.columnconfigure(i,weight=1,uniform="samples")
                ttk.Label(box,text=side.upper()+" SAMPLE",style="Eyebrow.TLabel").pack(anchor="w")
                ttk.Label(box,text=v["name"][:52],style="File.TLabel").pack(anchor="w")
                ttk.Label(box,text=f'{v["architecture"]}  ·  {v["size"]:,} bytes  ·  Entropy {v["entropy"]:.3f}/8',style="PanelMuted.TLabel").pack(anchor="w",pady=(3,5))
                for label,hashval in [("SHA-256",v["sha256"]),("Native IMPHASH",v["imphash"] or "Unavailable")]:
                    ttk.Label(box,text=label,style="PanelMuted.TLabel").pack(anchor="w")
                    cell=ttk.Frame(box,style="Panel.TFrame");cell.pack(fill="x",pady=(0,3))
                    e=ttk.Entry(cell,style="Hash.TEntry",font=(self.mono_font,9),width=25);e.insert(0,hashval);e.configure(state="readonly");e.pack(side="left",fill="x",expand=True)
                    ttk.Button(cell,text="Copy",style="Small.TButton",command=lambda val=hashval:self.copy(val),state="disabled" if hashval=="Unavailable" else "normal").pack(side="right",padx=(4,0))
                ttk.Label(box,text=v["packing"].get("status","Unknown"),style="PanelMuted.TLabel",wraplength=350).pack(anchor="w",pady=(4,0))
                av=v.get("imphash_validation",{}).get("status","Unavailable")
                ttk.Label(box,text="Engine check: "+str(av),style="Warn.TLabel" if av in ("MISMATCH","UNAVAILABLE") else "PanelMuted.TLabel").pack(anchor="w")
                ttk.Label(box,text=f'IMPHASH: {ctx["label"]} ({ctx["unique_normal_imports"]} unique imports)',style="Warn.TLabel" if ctx["level"] in ("low","caution") else "PanelAccent.TLabel",wraplength=350).pack(anchor="w")
            states=data["fingerprint_states"]
            status=ttk.Frame(frame);status.pack(fill="x",pady=(8,4))
            for label,key in [("SHA-256","sha256"),("Native IMPHASH","native_imphash"),("CLR P/Invoke","pinvoke_hash")]:
                ttk.Label(status,text=f'{label}: {states[key]}',style="Info.TLabel" if states[key]=="Match" else "Muted.TLabel").pack(side="left",padx=(0,18))
            main_warning=next((x for x in data.get("warnings",[]) if x["code"]=="imphash_low_discrimination"),None) or next((x for x in data.get("warnings",[]) if x["code"]=="same_imphash_different_sha256"),None)
            if main_warning:
                alert=ttk.Frame(frame,style="Panel.TFrame",padding=(12,8));alert.pack(fill="x",pady=(0,8))
                ttk.Label(alert,text="IMPHASH CORRELATION CAUTION",style="Warn.TLabel").pack(anchor="w")
                ttk.Label(alert,text="Same native IMPHASH, different SHA-256. "+main_warning["detail"] if main_warning["code"]=="imphash_low_discrimination" else main_warning["detail"],style="PanelMuted.TLabel",wraplength=790).pack(anchor="w")
            footer=ttk.Frame(frame);footer.pack(side="bottom",fill="x",pady=(8,0))
            notebook=ttk.Notebook(frame);notebook.pack(fill="both",expand=True)
            metrics=ttk.Frame(notebook,padding=5);notebook.add(metrics,text="Evidence similarity")
            warning_tab=ttk.Frame(notebook,padding=5);notebook.add(warning_tab,text="Correlation warnings")
            fuzzy_tab=ttk.Frame(notebook,padding=5);notebook.add(fuzzy_tab,text="Fuzzy fingerprints")
            treeframe=ttk.Frame(metrics);treeframe.pack(fill="both",expand=True)
            cols=("metric","similarity","common","left","right")
            tree=ttk.Treeview(treeframe,columns=cols,show="headings",height=4)
            for k,title,width in zip(cols,("Evidence","Jaccard","Shared","Left only","Right only"),(220,130,90,90,90)):
                tree.heading(k,text=title);tree.column(k,width=width,anchor="w" if k=="metric" else "e",stretch=True)
            scrollbar=ttk.Scrollbar(treeframe,orient="vertical",command=tree.yview);scrollbar.pack(side="right",fill="y");tree.configure(yscrollcommand=scrollbar.set);tree.pack(fill="both",expand=True)
            detail=tk.Text(metrics,height=4,wrap="word",bg=self.PANEL,fg=self.TXT,padx=8,pady=6,font=(self.mono_font,9),relief="flat");detail.pack(side="bottom",fill="x",pady=(5,0),before=treeframe)
            def show_metric(event=None):
                ids=tree.selection()
                if not ids:return
                x=data["metrics"][int(ids[0])]
                t=(x.get("comparison_note","")+"\n" if x.get("comparison_note") else "")+"Shared: "+(" · ".join(x["examples_common"]) or "—")+"\nLeft only: "+(" · ".join(x["examples_left"]) or "—")+"\nRight only: "+(" · ".join(x["examples_right"]) or "—")
                detail.configure(state="normal");detail.delete("1.0","end");detail.insert("1.0",t);detail.configure(state="disabled")
            for i,x in enumerate(data["metrics"]):
                v=x["jaccard_percent"]
                tree.insert("", "end",iid=str(i),values=(x["metric"],"N/A" if v is None else f"{v:.2f}%",*(x[k] if x[k] is not None else "—" for k in ("common","only_left","only_right"))))
            tree.bind("<<TreeviewSelect>>",show_metric);tree.selection_set("0");show_metric()
            def text_tab(tab,value):
                area=tk.Text(tab,wrap="word",bg=self.PANEL,fg=self.TXT,padx=12,pady=10,font=(self.ui_font,10),relief="flat")
                scroll=ttk.Scrollbar(tab,orient="vertical",command=area.yview);scroll.pack(side="right",fill="y");area.configure(yscrollcommand=scroll.set);area.pack(fill="both",expand=True)
                area.insert("1.0",value);area.configure(state="disabled")
            warning_text="\n\n".join(f'[{x["level"]}] {x["detail"]}' for x in data["warnings"])
            for side in ("left","right"):
                warning_text+="\n\n"+side.upper()+" SAMPLE — IMPHASH CONTEXT\n"+"\n".join(validation_engine_lines(data[side].get("imphash_validation",{})))+"\n"+"\n".join(x["detail"] for x in data[side]["imphash_context"]["reasons"])
            binary_tab=ttk.Frame(notebook,padding=5);notebook.add(binary_tab,text="Binary differences")
            text_tab(binary_tab,binary_comparison_text(data.get("binary_comparison")))
            text_tab(warning_tab,warning_text+"\n\n"+data["note"])
            text_tab(fuzzy_tab,"\n\n".join(f'{x["metric"]}: {x["value"] if x["value"] is not None else x["status"]}\n{x["interpretation"]}' for x in data["fuzzy_metrics"])+
                "\n\n"+ "\n\n".join(side.title()+"\n"+"\n".join(k.upper()+": "+(v["value"] or v["status"]) for k,v in data[side].get("fuzzy_hashes",{}).items()) for side in ("left","right")))
            protected={Path(x).resolve() for x in (left,right,self.rule_path) if x}
            def save(fmt):
                p=filedialog.asksaveasfilename(parent=win,defaultextension="."+fmt,filetypes=[(fmt.upper(),"*."+fmt)])
                if not p:return
                if Path(p).resolve() in protected:messagebox.showerror("Export","Cannot overwrite an input file or rule.",parent=win);return
                try:
                    if fmt=="json":Path(p).write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding="utf-8")
                    else:write_comparison_report(data,p)
                except OSError as exc:messagebox.showerror("Export",str(exc),parent=win)
            ttk.Button(footer,text="Copy summary",command=lambda:self.copy(comparison_summary(data))).pack(side="left")
            ttk.Button(footer,text="Export JSON",command=lambda:save("json")).pack(side="right")
            ttk.Button(footer,text="Export HTML",command=lambda:save("html")).pack(side="right",padx=6)
            return win
        def reanalyze(self):
            if self.path:self.start(self.path)
        def start(self,p):
            try:m=int(self.minimum.get());assert 4<=m<=32
            except (ValueError,AssertionError):messagebox.showerror("Invalid setting","String length must be 4–32.");return
            self.hex_offset=0;self.job+=1;job=self.job;self.analysis_minimum=m;self.path=p;self.data=None;self.current="Overview";self.busy=True;self.analysis_failed=False;self.phase.set("ANALYZING");self.phase_label.configure(style="Warn.TLabel");self.filename.set(Path(p).name[:100]);self.subtitle.set("Reading PE structures…");self.status.set("Analyzing — please wait");self.refresh_nav();self.render()
            rules=self.rule_path
            def worker():
                try:self.messages.put((job,analyze(p,m,rules),None))
                except Exception as e:self.messages.put((job,None,str(e)))
            threading.Thread(target=worker,daemon=True).start()
        def poll(self):
            try:
                while True:
                    job,data,error=self.messages.get_nowait()
                    if job!=self.job:continue
                    self.busy=False
                    if error:
                        self.analysis_failed=True;self.phase.set("ERROR");self.phase_label.configure(style="Danger.TLabel");self.subtitle.set("Analysis failed");self.status.set("Could not inspect this file");self.render();messagebox.showerror("Analysis failed",error)
                    else:
                        self.data=data;self.phase.set("ANALYZED");self.phase_label.configure(style="State.TLabel");f=data["file"];h=data["header"]
                        self.subtitle.set(f'{h["format"]}  ·  {h["machine"]}  ·  {h["type"]}  ·  {f["size"]:,} bytes  ·  {h["subsystem"]}')
                        self.status.set(f'Analysis complete  ·  {len(data["warnings"])} parser warnings  ·  YARA: {data["yara_status"]}')
                        self.refresh_nav();self.render()
            except queue.Empty:pass
            try:
                while True:
                    data,left,right,error=self.compare_messages.get_nowait()
                    self.compare_busy=False
                    if error:messagebox.showerror("Comparison",error)
                    else:
                        self.status.set("Sample comparison complete")
                        self.show_comparison(data,left,right)
            except queue.Empty:pass
            self.root.after(100,self.poll)
        def clear(self):
            if self.filter_job is not None:self.root.after_cancel(self.filter_job);self.filter_job=None
            for w in self.view.winfo_children():w.destroy()
            self.search_entry=None
        def panel(self,parent,title=None,padding=13):
            outer=tk.Frame(parent,bg=self.BORDER,padx=1,pady=1)
            inner=ttk.Frame(outer,style="Panel.TFrame",padding=padding);inner.pack(fill="both",expand=True)
            if title:ttk.Label(inner,text=title,style="PanelTitle.TLabel").pack(anchor="w",pady=(0,9))
            return outer,inner
        def scroll_area(self):
            shell=ttk.Frame(self.view);shell.pack(fill="both",expand=True)
            canvas=tk.Canvas(shell,bg=self.BG,highlightthickness=0,bd=0)
            scrollbar=ttk.Scrollbar(shell,orient="vertical",command=canvas.yview)
            scrollbar.pack(side="right",fill="y");canvas.pack(side="left",fill="both",expand=True)
            canvas.configure(yscrollcommand=scrollbar.set)
            inner=ttk.Frame(canvas,padding=(0,0,5,8))
            window=canvas.create_window(0,0,anchor="nw",window=inner)
            def resize(event=None):
                if canvas.winfo_exists():canvas.configure(scrollregion=canvas.bbox("all"))
            inner.bind("<Configure>",resize)
            canvas.bind("<Configure>",lambda e:canvas.itemconfigure(window,width=e.width))
            # Apply scrolling only for events inside the overview; no global binding.
            def wheel(e):
                delta=(-1 if getattr(e,"num",None)==4 else 1 if getattr(e,"num",None)==5 else -int(e.delta/120))
                if delta:canvas.yview_scroll(delta,"units")
            def attach(widget):
                widget.bind("<MouseWheel>",wheel,add="+");widget.bind("<Button-4>",wheel,add="+");widget.bind("<Button-5>",wheel,add="+")
                for child in widget.winfo_children():attach(child)
            canvas.after_idle(lambda:attach(shell) if shell.winfo_exists() else None)
            return inner
        def render(self):
            self.clear();self.heading.configure(text="Sample triage" if self.current=="Overview" else self.current)
            self.view_note.set("")
            if not self.data:
                card,body=self.panel(self.view,padding=30);card.pack(fill="both",expand=True)
                center=ttk.Frame(body,style="Panel.TFrame");center.place(relx=.5,rely=.43,anchor="center")
                if self.welcome_logo:ttk.Label(center,image=self.welcome_logo,style="Panel.TLabel").pack(pady=(0,18))
                title="Analyzing sample…" if self.busy else "Unable to read file" if self.analysis_failed else "Begin static malware triage"
                ttk.Label(center,text=title,style="Value.TLabel").pack()
                detail="Parsing headers, metadata, imports and static evidence." if self.busy else "Select another file or retry the analysis." if self.analysis_failed else "Inspect Windows executables, libraries and drivers without executing them."
                ttk.Label(center,text=detail,style="PanelMuted.TLabel",wraplength=460,justify="center").pack(pady=(11,20))
                if not self.busy:ttk.Button(center,text="＋ Analyze sample",style="Accent.TButton",command=self.open_file).pack()
                else:
                    progress=ttk.Progressbar(center,mode="indeterminate",length=230);progress.pack();progress.start(14)
                return
            if self.current=="Overview":
                self.view_note.set("STATIC EVIDENCE");self.overview()
            elif self.current=="Hex preview":self.hexview()
            elif self.current=="Address converter":self.address_view()
            elif self.current=="Disassembly":self.disasm_view()
            elif self.current in ("Headers","Overlay"):
                data=self.data["header" if self.current=="Headers" else "overlay"];rows=[]
                for k,v in data.items():
                    if isinstance(v,dict):rows.extend({"field":n,"value":"Enabled" if x else "Not flagged"} for n,x in v.items())
                    else:rows.append({"field":k.replace("_"," ").title(),"value":v})
                self.make_table(rows,["field","value"])
            else:
                key,cols=SPECS[self.current];self.view_note.set(f"{len(self.data[key]):,} records")
                if self.current=="Packing":
                    packing=self.data["packing"]
                    panel,body=self.panel(self.view,"Packing assessment",padding=10)
                    panel.pack(fill="x",pady=(0,10))
                    text=packing["status"]+" · "+(packing["packer_hints"] or "No known marker names")
                    details=packing_context_lines(packing)
                    ttk.Label(body,text=text+"\n"+"\n".join(details) if details else text,style="Panel.TLabel",wraplength=760).pack(anchor="w")
                if self.current=="Entropy map":
                    chart,body=self.panel(self.view,"Entropy by file offset",padding=10);chart.pack(fill="x",pady=(0,10));self.entropy_plot(body,130)
                self.make_table(self.data[key],cols)
        def copy(self,value):
            self.root.clipboard_clear();self.root.clipboard_append(str(value));self.status.set("Copied to clipboard")
        def entropy_plot(self,parent,height=130):
            rows=self.data["entropy_map"];profile=self.data["entropy_profile"];size=max(1,self.data["file"]["size"])
            plot=tk.Canvas(parent,height=height,bg=self.PANEL,highlightthickness=0,bd=0);plot.pack(fill="x",expand=True)
            def paint(event=None):
                plot.delete("all");w=max(120,plot.winfo_width());h=max(height,plot.winfo_height())
                l,r,t,b=24,w-8,8,h-23;span=max(1,r-l)
                for value in (0,4,8):
                    y=b-(b-t)*value/8;plot.create_line(l,y,r,y,fill=self.BORDER,dash=(3,4))
                    plot.create_text(l-6,y,text=str(value),anchor="e",fill=self.MUTED,font=(self.mono_font,8))
                # Draw proportional raw-file blocks rather than invented or interpolated activity.
                for row in rows:
                    off=int(row["offset"],16);n=row["size"];val=max(0,min(8,row["entropy"]))
                    x=l+span*off/size;x2=max(x+1,l+span*(off+n)/size)
                    y=b-(b-t)*val/8
                    plot.create_rectangle(x,y,min(r,x2),b,fill=self.PINK if row["band"]=="High" else self.ACC,outline="")
                plot.create_text(l,b+12,text="0x0",anchor="w",fill=self.MUTED,font=(self.mono_font,8))
                plot.create_text(r,b+12,text=hx(size),anchor="e",fill=self.MUTED,font=(self.mono_font,8))
            plot.bind("<Configure>",paint);plot.after_idle(lambda:paint() if plot.winfo_exists() else None)
            text=f'{profile["analyzed_blocks"]:,} / {profile["total_blocks"]:,} blocks · {profile["high_entropy_blocks"]:,} high entropy'
            if profile["sampled"]:text+=" · sampled"
            ttk.Label(parent,text=text,style="PanelMuted.TLabel",wraplength=380).pack(anchor="w",pady=(3,0))
        def section_plot(self,parent):
            rows=self.data["sections"];size=max(1,self.data["file"]["size"])
            chart=tk.Canvas(parent,height=25,bg=self.PANEL,highlightthickness=0,bd=0);chart.pack(fill="x",pady=(4,8))
            colors=(self.ACC,self.VIOLET,self.PINK,self.WARN,"#59B4FD")
            def paint(event=None):
                chart.delete("all");w=max(20,chart.winfo_width())
                chart.create_rectangle(0,3,w,22,fill=self.TRACK,outline="")
                for i,row in enumerate(rows):
                    start=max(0,min(size,row["raw_offset"]));end=max(start,min(size,start+row["raw_size"]))
                    if end>start:chart.create_rectangle(start*w/size,3,max(start*w/size+1,end*w/size-1),22,fill=colors[i%len(colors)],outline="")
            chart.bind("<Configure>",paint);chart.after_idle(lambda:paint() if chart.winfo_exists() else None)
            for i,row in enumerate(rows[:4]):
                line=ttk.Frame(parent,style="Panel.TFrame");line.pack(fill="x",pady=2)
                tk.Frame(line,bg=colors[i%len(colors)],width=7,height=7).pack(side="left",padx=(0,7))
                ttk.Label(line,text=row["name"],style="Panel.TLabel").pack(side="left")
                value="N/A" if row["entropy"] is None else f'{row["entropy"]:.2f}/8'
                ttk.Label(line,text=f'{row["permissions"]}   {value}',style="Sub.TLabel").pack(side="right")
            if len(rows)>4:ttk.Label(parent,text=f"+ {len(rows)-4} additional sections",style="PanelMuted.TLabel").pack(anchor="w")
        def overview(self):
            d=self.data;f=d["file"];h=d["header"];page=self.scroll_area()
            cards=ttk.Frame(page);cards.pack(fill="x",pady=(0,12))
            metrics=[
                ("FILE ENTROPY",f'{f["entropy"]:.2f} / 8',f'{len(d["sections"])} sections',"Value",self.ACC),
                ("NATIVE IMPORTS",f'{len(d["imports"]):,}',f'{len(d["dotnet_pinvoke"]):,} CLR P/Invoke',"NeutralValue",self.VIOLET),
                ("STATIC CAPABILITIES",f'{len(d["capabilities"]):,}',f'{len(d["indicators"]):,} heuristic indicators',"VioletValue",self.VIOLET),
                ("IOC CANDIDATES",f'{len(d["iocs"]):,}',f'{len(d["strings"]):,} extracted strings',"PinkValue",self.PINK)]
            for i,(name,value,description,style,color) in enumerate(metrics):
                frame=tk.Frame(cards,bg=self.BORDER,padx=1,pady=1);frame.grid(row=0,column=i,sticky="nsew",padx=(0,0 if i==3 else 9))
                cards.columnconfigure(i,weight=1,uniform="metrics")
                tk.Frame(frame,bg=color,height=2).pack(fill="x")
                body=ttk.Frame(frame,style="Panel.TFrame",padding=(12,8));body.pack(fill="both",expand=True)
                ttk.Label(body,text=name,style="Sub.TLabel").pack(anchor="w")
                ttk.Label(body,text=value,style=style+".TLabel").pack(anchor="w",pady=(2,0))
                ttk.Label(body,text=description,style="PanelMuted.TLabel").pack(anchor="w")
            grid=ttk.Frame(page);grid.pack(fill="x",pady=(0,12));grid.columnconfigure(0,weight=4,uniform="dash");grid.columnconfigure(1,weight=6,uniform="dash")
            lc,left=self.panel(grid,"Binary profile",padding=12);lc.grid(row=0,column=0,sticky="nsew",padx=(0,9))
            ttk.Label(left,text="ENTROPY BY FILE OFFSET",style="Sub.TLabel").pack(anchor="w")
            self.entropy_plot(left,110)
            ttk.Frame(left,style="Line.TFrame",height=1).pack(fill="x",pady=10)
            ttk.Label(left,text="RAW SECTION MAP",style="Sub.TLabel").pack(anchor="w")
            self.section_plot(left)
            ttk.Button(left,text="Inspect sections",style="Small.TButton",command=lambda:self.navigate("Sections")).pack(anchor="w",pady=(9,0))
            rc,right=self.panel(grid,"File fingerprints",padding=12);rc.grid(row=0,column=1,sticky="nsew")
            candidate=f["pestudio_imphash_candidate"]
            hashes=[("Native IMPHASH",f["imphash"] or "(Unavailable)"),("SHA-256",f["sha256"]),("SHA-1",f["sha1"]),("MD5",f["md5"])]
            if candidate:hashes.insert(1,(CLR_COMPAT_LABEL,candidate))
            if d["dotnet"]["present"]:hashes.append(("P/Invoke fingerprint",f["pinvoke_hash"] or "(Unavailable)"))
            if f["exphash"]:hashes.append(("EXPHASH",f["exphash"]))
            for i,(key,value) in enumerate(hashes):
                line=ttk.Frame(right,style="Panel.TFrame");line.pack(fill="x",pady=(0,4))
                # Stacked labels leave enough width for the complete hash on typical laptop screens.
                ttk.Label(line,text=key,wraplength=390,style="PanelAccent.TLabel" if i==0 else "PanelMuted.TLabel").pack(anchor="w",pady=(0,2))
                field=ttk.Frame(line,style="Panel.TFrame");field.pack(fill="x")
                ent=ttk.Entry(field,style="Hash.TEntry",font=(self.mono_font,9),width=24);ent.insert(0,value);ent.configure(state="readonly");ent.pack(side="left",fill="x",expand=True)
                ttk.Button(field,text="Copy",width=5,style="Small.TButton",command=lambda x=value:self.copy(x),state="disabled" if value=="(Unavailable)" else "normal").pack(side="right",padx=(6,0))
            if candidate:note="Native IMPHASH unavailable. MD5("+f["pestudio_imphash_input"]+"). "+CLR_COMPAT_SCOPE
            else:note=f["imphash_status"]
            ttk.Label(right,text=note,style="PanelMuted.TLabel",wraplength=390).pack(anchor="w",pady=(2,0))
            v=d.get("imphash_validation",{})
            if v:
                ttk.Label(right,text="Cross-validation · "+v["status"]+" · "+str(len(v.get("matching_engines",[])))+" matching digest engine(s)",style="Warn.TLabel" if v["status"] in ("MISMATCH","UNAVAILABLE") else "PanelMuted.TLabel",wraplength=390).pack(anchor="w",pady=(4,0))
            ctx=d.get("imphash_context",{})
            if ctx:
                color="Warn.TLabel" if ctx["level"] in ("low","caution") else "PanelMuted.TLabel"
                ttk.Label(right,text=f'IMPHASH context · {ctx["label"]}',style=color,wraplength=390).pack(anchor="w",pady=(6,2))
                detail=next((x["detail"] for x in ctx["reasons"] if x["code"]!="interpretation"),ctx["reasons"][-1]["detail"])
                ttk.Label(right,text=detail,style="PanelMuted.TLabel",wraplength=390).pack(anchor="w")
                ttk.Button(right,text="Review fingerprint context ›",style="Small.TButton",command=self.fingerprint_dialog).pack(anchor="w",pady=(3,0))

            ttk.Button(right,text="SHA-256 lookup ↗",style="Small.TButton",command=lambda:webbrowser.open("https://www.virustotal.com/gui/file/"+f["sha256"])).pack(anchor="w",pady=(6,0))
            report,body=self.panel(page,"Threat hunting leads",padding=12);report.pack(fill="x",pady=(0,8))
            top=ttk.Frame(body,style="Panel.TFrame");top.pack(fill="x",pady=(0,8))
            counts={k:sum(x["level"]==k for x in d["indicators"]) for k in ("High","Medium","Info")}
            for key,style in (("High","Danger"),("Medium","Warn"),("Info","Info")):
                ttk.Label(top,text=f'{counts[key]}  {key.upper()}',style=style+".TLabel").pack(side="left",padx=(0,14))
            ttk.Button(top,text="Review evidence ›",style="Small.TButton",command=lambda:self.navigate("Indicators")).pack(side="right")
            ttk.Button(top,text="IOCs ›",style="Small.TButton",command=lambda:self.navigate("IOCs")).pack(side="right",padx=(0,6))
            # Severity distribution is computed directly from static indicators, not a risk score.
            total=max(1,sum(counts.values()))
            strip=tk.Canvas(body,height=8,bg=self.TRACK,highlightthickness=0,bd=0);strip.pack(fill="x",pady=(0,9))
            def paint_severity(event=None):
                strip.delete("all")
                w=strip.winfo_width();x=0
                for key,color in (("High",self.DANGER),("Medium",self.WARN),("Info",self.ACC)):
                    end=x+w*counts[key]/total
                    if counts[key]:strip.create_rectangle(x,0,end,8,fill=color,outline="")
                    x=end
            strip.bind("<Configure>",paint_severity)
            ttk.Label(body,text=d["packing"]["status"]+" · "+(d["packing"]["packer_hints"] or "No packer names detected"),style="Panel.TLabel",wraplength=700).pack(anchor="w",pady=(0,6))
            for row in d["indicators"][:5]:
                item=ttk.Frame(body,style="Panel.TFrame");item.pack(fill="x",pady=(2,4))
                style={"High":"Danger","Medium":"Warn","Info":"Info"}.get(row["level"],"PanelMuted")
                ttk.Label(item,text=row["level"].upper(),style=style+".TLabel",width=9).pack(side="left",anchor="n")
                ttk.Label(item,text=row["title"],style="Panel.TLabel",wraplength=600).pack(side="left",fill="x",expand=True)
            ttk.Label(body,text="Heuristic evidence only — not a malware verdict.",style="PanelMuted.TLabel").pack(anchor="w",pady=(6,0))
        def fmt(self,r,c):
            v=r.get(c,"")
            if isinstance(v,bool):return "Yes" if v else "No"
            if c in ("offset","rva","raw_offset","va","block_rva","target_rva") and isinstance(v,int):return hx(v)
            return str(v)
        def make_table(self,rows,cols,compact=False):
            self.rows=rows;self.cols=cols;self.page=0;self.filtered=list(rows);self.sort_key=None;self.reverse=False
            toolbar=ttk.Frame(self.view);toolbar.pack(fill='x',pady=(0,9))
            ttk.Label(toolbar,text="FILTER",style="Muted.TLabel").pack(side="left",padx=(0,8))
            self.search=tk.StringVar();self.search_entry=ttk.Entry(toolbar,textvariable=self.search);self.search_entry.pack(side='left',fill='x',expand=True)
            self.search_entry.insert(0,"")
            self.search.trace_add('write',lambda *_:self.schedule_filter())
            self.count=tk.StringVar()
            ttk.Label(toolbar,textvariable=self.count,style="Muted.TLabel").pack(side='right')
            ttk.Button(toolbar,text="Clear",command=lambda:self.search.set("")).pack(side='right',padx=4)
            tbl=ttk.Frame(self.view);tbl.pack(fill='both',expand=True)
            self.tree=ttk.Treeview(tbl,columns=cols,show='headings',selectmode='browse')
            y=ttk.Scrollbar(tbl,orient='vertical',command=self.tree.yview);x=ttk.Scrollbar(tbl,orient='horizontal',command=self.tree.xview)
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            self.tree.grid(row=0,column=0,sticky='nsew');y.grid(row=0,column=1,sticky='ns');x.grid(row=1,column=0,sticky='ew');tbl.columnconfigure(0,weight=1);tbl.rowconfigure(0,weight=1)
            widths={"level":86,"title":255,"evidence":375,"meaning":430,"text":620,"value":540,"field":215,"function":255,"dll":165,"category":220,"technique":190,"sha256":470,"md5":260,"detail":500,"content":560}
            for c in cols:
                self.tree.heading(c,text=c.replace('_',' ').title(),command=lambda k=c:self.sort(k))
                self.tree.column(c,width=widths.get(c,130),minwidth=60,stretch=False)
            for tag,fg in [("High",self.DANGER),("Medium",self.WARN),("Info",self.ACC)]:
                self.tree.tag_configure(tag,foreground=fg)
            self.tree.tag_configure("stripe",background=self.ALT)
            self.tree.bind('<Double-1>',self.details);self.tree.bind('<Control-c>',lambda e:self.copy_row())
            foot=ttk.Frame(self.view);foot.pack(fill='x',pady=(6,0))
            ttk.Button(foot,text="‹ Previous",command=lambda:self.change_page(-1)).pack(side='left');ttk.Button(foot,text="Next ›",command=lambda:self.change_page(1)).pack(side='left',padx=5)
            ttk.Button(foot,text="Copy row",command=self.copy_row).pack(side='right');ttk.Button(foot,text="Details",command=self.details).pack(side='right',padx=5)
            self.display_page()
        def focus_search(self,e=None):
            if getattr(self,"search_entry",None):self.search_entry.focus_set()
        def schedule_filter(self):
            if self.filter_job is not None:self.root.after_cancel(self.filter_job)
            self.filter_job=self.root.after(180,self.apply_filter)
        def apply_filter(self):
            if self.filter_job is not None:self.root.after_cancel(self.filter_job);self.filter_job=None
            if not getattr(self,"tree",None) or not self.tree.winfo_exists():return
            q=self.search.get().casefold().strip()
            self.filtered=[r for r in self.rows if not q or any(q in self.fmt(r,c).casefold() for c in self.cols)]
            self.page=0;self.display_page()
        def sort(self,c):
            self.reverse=not self.reverse if self.sort_key==c else False;self.sort_key=c
            self.filtered.sort(key=lambda r:(0,r.get(c)) if isinstance(r.get(c),(int,float)) else (1,str(r.get(c,"")).casefold()),reverse=self.reverse)
            self.page=0;self.display_page()
        def change_page(self,delta):
            self.page=max(0,min(max(0,(len(self.filtered)-1)//self.page_size),self.page+delta));self.display_page()
        def display_page(self):
            self.tree.delete(*self.tree.get_children());begin=self.page*self.page_size;end=min(begin+self.page_size,len(self.filtered))
            for i,r in enumerate(self.filtered[begin:end],begin):
                self.tree.insert('', 'end',iid=str(i),values=[self.fmt(r,c)[:1400] for c in self.cols],tags=(r.get("level",""),"stripe" if i%2 else ""))
            self.count.set(f'{begin+1 if end else 0:,}–{end:,} of {len(self.filtered):,}')
        def selected(self):
            sel=self.tree.selection()
            return self.filtered[int(sel[0])] if sel else None
        def copy_row(self):
            row=self.selected()
            if row:self.copy('\n'.join(f'{c}: {self.fmt(row,c)}' for c in self.cols))
        def details(self,e=None):
            row=self.selected()
            if not row:return
            win=tk.Toplevel(self.root);win.title("Record details");win.geometry("760x440");win.configure(bg=self.BG)
            columns=tuple(self.cols);details="\n".join(f"{c}: {self.fmt(row,c)}" for c in columns)
            text=tk.Text(win,bg=self.PANEL,fg=self.TXT,wrap="word",font=(self.mono_font,10),padx=15,pady=12,highlightthickness=1,highlightbackground=self.BORDER);text.pack(fill="both",expand=True,padx=10,pady=10);text.insert("1.0","\n\n".join(f"{c.upper()}\n{self.fmt(row,c)}" for c in columns));text.config(state="disabled")
            bar=ttk.Frame(win);bar.pack(pady=(0,8))
            ttk.Button(bar,text="Copy details",command=lambda:self.copy(details)).pack(side="left")
            for k in ("offset","file_offset","raw_offset","rva","thunk_rva","target_rva"):
                value=row.get(k)
                if value is None or value=="":continue
                try:
                    n=value if isinstance(value,int) else int(value,16)
                    if "rva" in k:
                        m=address_candidates(self.data["header"],self.data["sections"],self.data["file"]["size"],"RVA",n)
                        if m["status"]!="Mapped":continue
                        n=m["mappings"][0]["offset"]
                    if 0<=n<self.data["file"]["size"]:
                        ttk.Button(bar,text="Open in hex",command=lambda o=n:(win.destroy(),self.jump_hex(o))).pack(side="left",padx=6)
                        break
                except (ValueError,TypeError):continue
        def jump_hex(self,offset):
            self.hex_offset=offset;self.navigate("Hex preview")
        def address_view(self):
            panel,body=self.panel(self.view,"Address converter");panel.pack(fill="x")
            ttk.Label(body,text="Convert raw file offset, RVA and preferred VA. Overlapping or virtual-only addresses are not guessed.",style="PanelMuted.TLabel",wraplength=750).pack(anchor="w")
            bar=ttk.Frame(body,style="Panel.TFrame");bar.pack(fill="x",pady=10)
            kind=ttk.Combobox(bar,values=("RVA","VA","Offset"),state="readonly",width=10);kind.set("RVA");kind.pack(side="left")
            addr=ttk.Entry(bar,width=22);addr.insert(0,self.data["header"]["entry_point_rva"]);addr.pack(side="left",padx=6)
            state=tk.StringVar()
            ttk.Label(body,textvariable=state,style="Panel.TLabel",wraplength=720,justify="left").pack(anchor="w")
            def calculate():
                self.address_target=None
                try:
                    m=address_candidates(self.data["header"],self.data["sections"],self.data["file"]["size"],kind.get(),int(addr.get(),16))
                    lines=[m["status"]]
                    for o in m["mappings"]:
                        lines.append(" · ".join(f"{k}: {hx(o[k]) if isinstance(o[k],int) else o[k]}" for k in ("region","offset","rva","va")))
                    state.set("\n".join(lines))
                    if len(m["mappings"])==1 and m["status"] in ("Mapped","Raw file data without a mapped RVA"):
                        self.address_target=m["mappings"][0]["offset"]
                except ValueError as exc:state.set(str(exc))
                jump.configure(state="normal" if self.address_target is not None else "disabled")
            ttk.Button(bar,text="Convert",style="Accent.TButton",command=calculate).pack(side="left")
            jump=ttk.Button(bar,text="Open in hex",command=lambda:self.jump_hex(self.address_target));jump.pack(side="left",padx=6)
            addr.bind("<Return>",lambda e:calculate());calculate()
        def disasm_view(self):
            bar=ttk.Frame(self.view);bar.pack(fill="x",pady=(0,6))
            kind=ttk.Combobox(bar,values=("RVA","VA","Offset"),state="readonly",width=9);kind.set("RVA");kind.pack(side="left")
            addr=ttk.Entry(bar,width=18);addr.insert(0,self.data["header"]["entry_point_rva"]);addr.pack(side="left",padx=6)
            status=tk.StringVar(value=self.data["disassembly_status"])
            ttk.Label(self.view,textvariable=status,style="Muted.TLabel",wraplength=750).pack(anchor="w",pady=(0,8))
            self.make_table(self.data["disassembly"],SPECS["Disassembly"][1])
            def decode():
                try:
                    raw=verified_sample(self.data)
                    rows,note=disassemble_bytes(raw,self.data["header"],self.data["sections"],kind.get(),int(addr.get(),16),512)
                    status.set(note);self.rows=rows;self.page=0;self.apply_filter()
                except (ValueError,OSError) as exc:status.set(str(exc))
            ttk.Button(bar,text="Decode 512 bytes",style="Accent.TButton",command=decode).pack(side="left")
            addr.bind("<Return>",lambda e:decode())
        def hexview(self):
            bar=ttk.Frame(self.view);bar.pack(fill="x",pady=(0,9))
            ttk.Label(bar,text="FILE OFFSET (HEX)",style="Muted.TLabel").pack(side="left")
            offset=ttk.Entry(bar,width=15,font=(self.mono_font,10));offset.insert(0,hx(self.hex_offset));offset.pack(side="left",padx=7)
            searchbar=ttk.Frame(self.view);searchbar.pack(fill="x",pady=(0,7))
            mode=ttk.Combobox(searchbar,values=("Hex","ASCII"),state="readonly",width=9);mode.set("Hex");mode.pack(side="left")
            query=ttk.Entry(searchbar);query.pack(side="left",fill="x",expand=True,padx=6)
            search_note=tk.StringVar(value="Search from file start or after current offset.")
            ttk.Label(self.view,textvariable=search_note,style="Muted.TLabel",wraplength=700).pack(anchor="w")
            snapshot=None
            try:snapshot=verified_sample(self.data)
            except (OSError,ValueError) as exc:search_note.set(str(exc))
            box,inner=self.panel(self.view,"Hexadecimal view",padding=10);box.pack(fill="both",expand=True)
            ttk.Label(inner,text="512 bytes per page · raw file data · read only",style="PanelMuted.TLabel").pack(anchor="w",pady=(0,8))
            shell=ttk.Frame(inner,style="Panel.TFrame");shell.pack(fill="both",expand=True)
            t=tk.Text(shell,bg=self.ALT,fg=self.TXT,font=(self.mono_font,10),wrap="none",padx=12,pady=10,highlightthickness=1,highlightbackground=self.BORDER)
            ys=ttk.Scrollbar(shell,orient="vertical",command=t.yview);xs=ttk.Scrollbar(shell,orient="horizontal",command=t.xview)
            t.configure(yscrollcommand=ys.set,xscrollcommand=xs.set)
            t.grid(row=0,column=0,sticky="nsew");ys.grid(row=0,column=1,sticky="ns");xs.grid(row=1,column=0,sticky="ew")
            shell.columnconfigure(0,weight=1);shell.rowconfigure(0,weight=1)
            t.tag_configure("address",foreground=self.VIOLET);t.tag_configure("ascii",foreground=self.ACC);t.tag_configure("muted",foreground=self.MUTED)
            def load(delta=0):
                try:
                    start=max(0,int(offset.get(),16)+delta)
                    if snapshot is None:raise ValueError("Verified sample snapshot unavailable; reanalyze first.")
                    start=min(start,len(snapshot));raw=snapshot[start:start+512];self.hex_offset=start
                    offset.delete(0,"end");offset.insert(0,hex(start))
                    t.configure(state="normal");t.delete("1.0","end")
                    t.insert("end","OFFSET    "+" ".join(f"{i:02X}" for i in range(16))+"   ASCII\n","muted")
                    if not raw:t.insert("end","(End of file)","muted")
                    for i in range(0,len(raw),16):
                        b=raw[i:i+16];t.insert("end",f"{start+i:08X}  ","address")
                        t.insert("end",f'{" ".join(f"{x:02X}" for x in b):47}  ')
                        t.insert("end","|"+"".join(chr(x) if 32<=x<127 else "." for x in b)+"|\n","ascii")
                    t.configure(state="disabled")
                except (ValueError,OSError,OverflowError) as e:search_note.set(str(e))
            def search_bytes(next_match=False):
                try:
                    if snapshot is None:raise ValueError("Reanalyze the input first.")
                    start=min(len(snapshot),self.hex_offset+1) if next_match else 0
                    pos=find_bytes(snapshot,query.get(),mode.get(),start)
                    if pos<0:search_note.set("No match in the selected search range.");return
                    offset.delete(0,"end");offset.insert(0,hx(pos));load()
                    search_note.set("Match at "+hx(pos)+"; first byte displayed.")
                except (ValueError,UnicodeError) as exc:search_note.set(str(exc))
            ttk.Button(searchbar,text="Find first",command=search_bytes).pack(side="left")
            ttk.Button(searchbar,text="Find next",command=lambda:search_bytes(True)).pack(side="left",padx=5)
            ttk.Button(searchbar,text="Entry point",command=lambda:goto_entry()).pack(side="left")
            def goto_entry():
                m=address_candidates(self.data["header"],self.data["sections"],self.data["file"]["size"],"RVA",int(self.data["header"]["entry_point_rva"],16))
                if m["status"]!="Mapped":search_note.set(m["status"]);return
                offset.delete(0,"end");offset.insert(0,hx(m["mappings"][0]["offset"]));load()
            ttk.Button(bar,text="Go",style="Accent.TButton",command=load).pack(side="left")
            ttk.Button(bar,text="‹ 512 bytes",command=lambda:load(-512)).pack(side="left",padx=6)
            ttk.Button(bar,text="512 bytes ›",command=lambda:load(512)).pack(side="left");offset.bind("<Return>",lambda e:load());load()
        def export_menu(self):
            if not self.data:messagebox.showinfo("Export","Analyze a PE file first.");return
            menu=tk.Menu(self.root,tearoff=0)
            for title,fmt in [("HTML report","html"),("Complete JSON","json"),("Text summary","txt"),("IOC candidates — JSON","iocs.json"),("CSV — current table","csv")]:menu.add_command(label=title,command=lambda f=fmt:self.export(f))
            menu.tk_popup(self.root.winfo_pointerx(),self.root.winfo_pointery())
        def export(self,fmt):
            if fmt=="csv" and self.current not in SPECS and self.current not in ("Headers","Overlay"):messagebox.showinfo("CSV","Select a table in the navigation first.");return
            dest=filedialog.asksaveasfilename(defaultextension="."+fmt,initialfile=Path(self.data["file"]["name"]).stem+"_analysis."+fmt,filetypes=[(fmt.upper(),"*."+fmt)])
            if not dest:return
            # Protect inspected file against accidental overwrite.
            if Path(dest).resolve() in {Path(x).resolve() for x in (self.data["file"]["path"],self.rule_path) if x}:messagebox.showerror("Export","Choose a different filename.");return
            try:
                if fmt=="html":write_report(self.data,dest)
                elif fmt=="json":Path(dest).write_text(json.dumps(self.data,indent=2,ensure_ascii=False),encoding='utf-8')
                elif fmt=="txt":Path(dest).write_text(summary(self.data),encoding='utf-8')
                elif fmt=="iocs.json":Path(dest).write_text(json.dumps(ioc_export(self.data),indent=2,ensure_ascii=False),encoding="utf-8")
                else:
                    with open(dest,'w',encoding='utf-8',newline='') as f:
                        w=csv.writer(f);w.writerow(self.cols)
                        def neutralize(s):return "'"+s if s.lstrip().startswith(("=","+","-","@")) else s
                        w.writerows([neutralize(self.fmt(r,c)) for c in self.cols] for r in self.filtered)
                self.status.set(f"Saved {dest}")
            except OSError as e:messagebox.showerror("Export failed",str(e))
    root=tk.Tk();app=App(root)
    if _exercise is not None:root.after(0,lambda:_exercise(root,app))
    root.mainloop()
def main():
    p=argparse.ArgumentParser(description="NoctisTrace: offline static inspection of Windows PE files on Linux.")
    p.add_argument("file",nargs="?");p.add_argument("--cli",action="store_true",help="Analyze without GUI.");p.add_argument("--json",metavar="OUTPUT",help="Write complete JSON (- for stdout).");p.add_argument("--report",metavar="OUTPUT",help="Write standalone HTML report.");p.add_argument("--imphash","--native-imphash",dest="native_imphash",action="store_true",help="Strict native PE IMPHASH only.");p.add_argument("--pestudio-imphash","--clr-candidate",dest="clr_candidate",action="store_true",help="PEStudio-compatible CLR hash (validated scope; not native IMPHASH).");p.add_argument("--imphash-details","--verify-imphash",dest="imphash_details",action="store_true",help="Print native cross-validation and exact normalized input as JSON.");p.add_argument("--pinvoke-hash",action="store_true",help="Print only the CLR P/Invoke fingerprint (not native IMPHASH).");p.add_argument("--compare",metavar="SECOND_PE",help="Compare two samples by static evidence.");p.add_argument("--yara",metavar="RULES",help="Scan with a local YARA source file (optional yara-python).");p.add_argument("--strings-min",type=int,default=5);p.add_argument("--version",action="version",version=VERSION)
    p.add_argument("--check-imphash",metavar="REFERENCE_MD5",help="Compare a specified fingerprint against an analyst-supplied reference.")
    p.add_argument("--fingerprint-kind",choices=["native","clr-candidate","pinvoke"],default="native",help="Hash type for --check-imphash (default: native)")
    p.add_argument("--batch",metavar="DIRECTORY",help="Scan up to 1000 regular PE candidates in a directory.")
    p.add_argument("--recursive",action="store_true",help="Include subdirectories in batch analysis.")
    p.add_argument("--address",metavar="KIND:HEX",help="Convert RVA, VA or Offset (hexadecimal).")
    p.add_argument("--disasm",metavar="ENTRY_OR_KIND:HEX",help="Static x86/x64 instruction preview (entry or RVA/VA/Offset:hex).")
    p.add_argument("--disasm-bytes",type=int,default=256,help="Decoder byte limit, 1–4096.")
    p.add_argument("--ioc-export",metavar="OUTPUT",help="Export unverified IOC candidates as JSON.")
    a=p.parse_args()
    extra=(a.address,a.disasm,a.ioc_export)
    if a.recursive and not a.batch:p.error("--recursive requires --batch.")
    if a.batch:
        if a.file or any((a.compare,a.native_imphash,a.clr_candidate,a.pinvoke_hash,a.imphash_details,a.check_imphash,a.report,*extra)):p.error("--batch is a separate analysis mode; use --json to export.")
        try:
            if a.json and a.json!="-" and Path(a.json).exists():raise ValueError("Choose a new output filename for batch results.")
            r=batch_scan(a.batch,analyze,a.strings_min,a.yara,a.recursive,excluded=(a.json,a.yara))
            out=json.dumps(r,indent=2,ensure_ascii=False)
            if a.json and a.json!="-":
                with open(a.json,"x",encoding="utf-8") as f:f.write(out)
            else:print(out)
            if a.json!="-":print(f'{len(r["results"])} candidate result(s); limit reached: {r["limit_reached"]}',file=sys.stderr)
            return 0 if not any(x["status"]!="Analyzed" for x in r["results"]) and not r["limit_reached"] else 1
        except (ValueError,OSError) as exc:print("NoctisTrace: "+str(exc),file=sys.stderr);return 1
    if any((a.address,a.disasm)):
        if not a.file or sum(bool(x) for x in (a.address,a.disasm))!=1 or any((a.compare,a.native_imphash,a.clr_candidate,a.pinvoke_hash,a.imphash_details,a.check_imphash,a.report,a.json,a.ioc_export,a.yara)):
            p.error("Choose one standalone address or disassembly mode with one input file.")
        try:
            from pe_engine import PE,read_sample
            raw=read_sample(a.file);pe=PE(raw);h=pe.parse()
            command=a.address or a.disasm
            if command.lower()=="entry" and a.disasm:kind,value="RVA",None
            else:
                kind,val=command.split(":",1);kind={"rva":"RVA","va":"VA","offset":"Offset"}[kind.lower()];value=int(val,16)
            if a.address:
                r=address_candidates(h,pe.sections,len(raw),kind,value)
                success=r["status"]=="Mapped"
            else:
                rows,status=disassemble_bytes(raw,h,pe.sections,kind,value,a.disasm_bytes)
                r=dict(status=status,rows=rows);success=bool(rows)
            print(json.dumps(r,indent=2,ensure_ascii=False));return 0 if success else 1
        except (ValueError,KeyError,OSError) as exc:print("NoctisTrace: "+str(exc),file=sys.stderr);return 1
    if a.ioc_export and any((a.compare,a.native_imphash,a.clr_candidate,a.pinvoke_hash,a.imphash_details,a.check_imphash)):p.error("--ioc-export requires a normal sample analysis.")
    if a.check_imphash:
        if not a.file:p.error("A file is required for --check-imphash.")
        if any((a.native_imphash,a.clr_candidate,a.imphash_details,a.pinvoke_hash,a.compare,a.yara,a.report,a.json)):p.error("--check-imphash is a standalone reference-check command.")
        try:
            analysis=analyze(a.file,a.strings_min)
            obj=validate_reference_hash(analysis,a.check_imphash,a.fingerprint_kind)
            if a.fingerprint_kind=="native":
                v=analysis["imphash_validation"]
                obj["cross_validation"]=v["status"];obj["import_coverage"]=v["coverage"]
                obj["engines"]=validation_engine_rows(v)
                obj["matching_engines"]=v["matching_engines"]
            print(json.dumps(obj,indent=2))
            return 0 if obj["status"]=="match" else 1
        except (OSError,ValueError,PEError) as e:print(f"NoctisTrace: {e}",file=sys.stderr);return 1
    hash_modes=(a.native_imphash,a.clr_candidate,a.pinvoke_hash,a.imphash_details)
    if sum(hash_modes)>1:p.error("Choose one fingerprint mode.")
    if any(hash_modes):
        if not a.file:p.error("A file is required for fingerprint extraction.")
        if any((a.compare,a.yara,a.json,a.report)):p.error("Fingerprint modes are standalone commands.")
        try:
            if a.clr_candidate:
                value,status=clr_candidate_file(a.file)
                if value:print("NoctisTrace: "+CLR_COMPAT_LABEL+"; not native IMPHASH. "+CLR_COMPAT_SCOPE,file=sys.stderr)
            elif a.pinvoke_hash:
                value,status=pinvoke_hash_file(a.file)
            else:
                audit=audit_imphash_file(a.file)
                if a.imphash_details:
                    print(json.dumps(audit,indent=2,ensure_ascii=False))
                    return 0 if audit["status"]=="MATCH" and audit["coverage"]=="Parsed sequence agrees" else 1 if audit["status"]=="MISMATCH" or audit["coverage"]=="Incomplete or uncertain" else 2
                value=audit["primary"]["value"];status=audit["primary"]["status"]
                if value and (audit["status"]!="MATCH" or audit["coverage"]!="Parsed sequence agrees"):
                    print("NoctisTrace: primary pefile digest; cross-validation "+audit["status"]+" / "+audit["coverage"]+". See --imphash-details.",file=sys.stderr)
            if not value:
                print("NoctisTrace: "+status+". For CLR use --clr-candidate or --pinvoke-hash explicitly.",file=sys.stderr);return 1
            print(value);return 0
        except (OSError,ValueError,PEError) as e:print(f"NoctisTrace: {e}",file=sys.stderr);return 1
    if a.compare:
        if not a.file:p.error("An input file and --compare SECOND_PE are required.")
        try:
            protected={Path(x).resolve() for x in [a.file,a.compare,a.yara] if x}
            for target in (a.json,a.report):
                if target and target!="-" and Path(target).resolve() in protected:raise PEError("Output must not overwrite an input.")
            r=compare_analyses(analyze(a.file,a.strings_min,a.yara),analyze(a.compare,a.strings_min,a.yara))
            if a.json:
                content=json.dumps(r,indent=2,ensure_ascii=False)
                if a.json=="-":print(content)
                else:Path(a.json).write_text(content,encoding="utf-8")
            if a.report:write_comparison_report(r,a.report)
            if a.json!="-":print(comparison_summary(r),end="")
        except (OSError,PEError) as e:print(f"NoctisTrace: {e}",file=sys.stderr);return 1
        return 0
    if a.cli or a.json or a.report or a.yara or a.ioc_export:
        if not a.file:p.error("A file is required for CLI analysis.")
        try:
            r=analyze(a.file,a.strings_min,a.yara)
            outputs=[Path(x).resolve() for x in (a.json,a.report,a.ioc_export) if x and x!="-"]
            if len(outputs)!=len(set(outputs)):raise PEError("Choose different output destinations.")
            for path in (a.json,a.report,a.ioc_export):
                if path and path!="-" and any(Path(path).resolve()==Path(x).resolve() or (Path(path).exists() and Path(x).exists() and os.path.samefile(path,x)) for x in [a.file,a.yara] if x):raise PEError("Output must not overwrite the input file.")
            if a.ioc_export:
                if a.ioc_export=="-":raise ValueError("Choose a filename for IOC export.")
                Path(a.ioc_export).write_text(json.dumps(ioc_export(r),indent=2,ensure_ascii=False),encoding="utf-8")
            if a.json:
                out=json.dumps(r,indent=2,ensure_ascii=False)
                if a.json=="-":print(out)
                else:Path(a.json).write_text(out,encoding="utf-8")
            if a.report:write_report(r,a.report)
            if a.json!="-":print(summary(r),end='')
        except (OSError,PEError,ValueError) as e:print(f"NoctisTrace: {e}",file=sys.stderr);return 1
    else:
        try:gui(a.file)
        except ImportError:print("Tkinter not installed. Install python3-tkinter (Fedora) or python3-tk (Debian/Ubuntu), or use --cli.",file=sys.stderr);return 1
        except Exception as e:print(f"Cannot start graphical interface: {e}",file=sys.stderr);return 1
    return 0
if __name__=="__main__":raise SystemExit(main())
