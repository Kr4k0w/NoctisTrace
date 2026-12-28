#!/usr/bin/env python3
"""NoctisTrace native Linux desktop UI and command line."""
from __future__ import annotations
import argparse, json, csv, html, sys, os, subprocess, threading, queue, webbrowser
from pathlib import Path
from pe_engine import analyze, PEError, hx, imphash_file, compatible_imphash_file, pinvoke_hash_file
from triage_engine import compare_analyses

VERSION="1.0.0"
NAME="NoctisTrace"
SPECS={
 "Indicators":("indicators",["level","title","evidence","meaning"]),
 "Packing":("packing_evidence",["signal","level","evidence","offset","packer"]),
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
    for title,(key,cols) in SPECS.items():
        if key.startswith("dotnet_") and not result["dotnet"]["present"]:continue
        body+=f'<h2>{title} ({len(result[key]):,})</h2>'+table(result[key],cols,1000 if key=="strings" else 10000)
    Path(dest).write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NoctisTrace report</title><style>body{font:15px system-ui,sans-serif;color:#17243a;max-width:1500px;margin:42px auto;padding:0 28px}h1,h2{color:#16486b}table{border-collapse:collapse;width:100%;table-layout:auto}th,td{text-align:left;border-bottom:1px solid #dce5ec;padding:8px;overflow-wrap:anywhere;word-break:break-word}th{background:#e5eef5}td{max-width:500px;vertical-align:top}tr:nth-child(even){background:#f5f8fa}</style>'+body+'</html>',encoding='utf-8')
def summary(r):
    f=r["file"];h=r["header"]
    imp=f["imphash"] or f["pestudio_imphash_candidate"] or f["imphash_status"]
    label="IMPHASH (PEStudio-style CLR candidate)" if f["imphash_display_kind"]=="pestudio_clr_candidate" else "IMPHASH"
    lines=[f'{NAME} {VERSION} — Static PE analysis',f'File: {f["name"]}',f'SHA-256: {f["sha256"]}',f'MD5: {f["md5"]}',f'{label}: {imp}',f'Architecture: {h["machine"]} / {h["format"]}',f'Entropy: {f["entropy"]}/8',f'Sections: {len(r["sections"])} | Imports: {len(r["imports"])} | Exports: {len(r["exports"])} | Strings: {len(r["strings"])} | IOCs: {len(r["iocs"])}','', 'Indicators (heuristics only):']
    if r["dotnet"]["present"]:
        m=r["dotnet"]
        if f["pestudio_imphash_candidate"]:
            lines[5:5]=[f'Native IMPHASH: {f["imphash_status"]}',f'Compatibility input: MD5({f["pestudio_imphash_input"]})']
        lines[5+(2 if f["pestudio_imphash_candidate"] else 0):5+(2 if f["pestudio_imphash_candidate"] else 0)]=[f'P/Invoke hash (CLR; not native IMPHASH): {m["pinvoke_hash"] or m["pinvoke_hash_status"]}',f'CLR: {m.get("metadata_version","Unavailable")} | {len(r["dotnet_pinvoke"])} P/Invoke declarations | {len(r["dotnet_assemblies"])} assemblies/references']
    lines[-2:-2]=[f'Packing: {r["packing"]["status"]} | {r["packing"]["packer_hints"] or "No known marker names"}',f'Capabilities: {len(r["capabilities"])} | Payload/overlay observations: {len(r["payloads"])} | EXPHASH: {f["exphash"] or "N/A"}',f'YARA: {r["yara_status"]}']
    lines += [f'[{x["level"]}] {x["title"]} — {x["evidence"]}' for x in r["indicators"]]
    return '\n'.join(lines)+'\n'
def comparison_summary(r):
    lines=[f'{NAME} {VERSION} — Static sample comparison',f'Left: {r["left"]["name"]} ({r["left"]["sha256"]})',f'Right: {r["right"]["name"]} ({r["right"]["sha256"]})',f'SHA-256 identical: {r["identical_sha256"]} | native IMPHASH match: {r["native_imphash_match"]} | P/Invoke hash match: {r["pinvoke_hash_match"]}',r["note"],""]
    for x in r["metrics"]:
        v=x["jaccard_percent"];metric="N/A" if v is None else f"{v:.2f}%"
        lines.append(f'{x["metric"]}: {metric} similarity | common {x["common"]} | left only {x["only_left"]} | right only {x["only_right"]}')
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
            ("THREAT TRIAGE",["Overview","Indicators","Capabilities","Packing","Entropy map","IOCs","YARA matches"]),
            ("BINARY STRUCTURE",["Headers","Sections","Libraries","Imports","Exports","Resources","Payloads","Embedded PE","Directories","Debug","Certificates","TLS","Overlay","Version info","Layout checks","Reference checks"]),
            ("MANAGED / CLR",[".NET Overview",".NET P/Invoke",".NET Assemblies",".NET Modules",".NET Types",".NET Methods",".NET Streams",".NET User strings",".NET Tables"]),
            ("EVIDENCE",["Strings","Hex preview"])
        ]
        def __init__(self,root):
            import tkinter.font as tkfont
            self.root=root;self.data=None;self.path=None;self.rule_path=None
            self.compare_messages=queue.Queue();self.compare_busy=False;self.theme="dark";self.job=0
            self.messages=queue.Queue();self.current="Overview";self.sort_key=None;self.reverse=False
            self.rows=[];self.cols=[];self.filtered=[];self.page=0;self.page_size=1000;self.hex_offset=0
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
            for text,cmd in [("Export",self.export_menu),("Compare",self.open_compare),("YARA",self.choose_yara)]:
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
            win=tk.Toplevel(self.root);win.title("Static sample comparison");win.geometry("950x680")
            frame=ttk.Frame(win,padding=14);frame.pack(fill='both',expand=True)
            ttk.Label(frame,text="Sample comparison",style="Title.TLabel").pack(anchor='w')
            text=tk.Text(frame,wrap="word",bg=self.PANEL,fg=self.TXT,padx=12,pady=10,font=("TkFixedFont",10));text.pack(fill='both',expand=True,pady=8)
            text.insert('1.0',comparison_summary(data));text.configure(state="disabled")
            def save(fmt):
                p=filedialog.asksaveasfilename(parent=win,defaultextension="."+fmt,filetypes=[(fmt.upper(),"*."+fmt)])
                if not p:return
                if Path(p).resolve() in {Path(x).resolve() for x in (left,right,self.rule_path) if x}:messagebox.showerror("Export","Cannot overwrite an input file or rule.",parent=win);return
                try:
                    if fmt=="json":Path(p).write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding='utf-8')
                    else:write_comparison_report(data,p)
                except OSError as exc:messagebox.showerror("Export",str(exc),parent=win)
            row=ttk.Frame(frame);row.pack(fill='x')
            ttk.Button(row,text="Copy summary",command=lambda:self.copy(comparison_summary(data))).pack(side='left')
            ttk.Button(row,text="Export JSON",command=lambda:save("json")).pack(side='right')
            ttk.Button(row,text="Export HTML",command=lambda:save("html")).pack(side='right',padx=6)
        def reanalyze(self):
            if self.path:self.start(self.path)
        def start(self,p):
            try:m=int(self.minimum.get());assert 4<=m<=32
            except (ValueError,AssertionError):messagebox.showerror("Invalid setting","String length must be 4–32.");return
            self.job+=1;job=self.job;self.analysis_minimum=m;self.path=p;self.data=None;self.current="Overview";self.busy=True;self.analysis_failed=False;self.phase.set("ANALYZING");self.phase_label.configure(style="Warn.TLabel");self.filename.set(Path(p).name[:100]);self.subtitle.set("Reading PE structures…");self.status.set("Analyzing — please wait");self.refresh_nav();self.render()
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
            elif self.current in ("Headers","Overlay"):
                data=self.data["header" if self.current=="Headers" else "overlay"];rows=[]
                for k,v in data.items():
                    if isinstance(v,dict):rows.extend({"field":n,"value":"Enabled" if x else "Not flagged"} for n,x in v.items())
                    else:rows.append({"field":k.replace("_"," ").title(),"value":v})
                self.make_table(rows,["field","value"])
            else:
                key,cols=SPECS[self.current];self.view_note.set(f"{len(self.data[key]):,} records")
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
            hashes=[("IMPHASH · CLR compatibility candidate" if candidate else "IMPHASH",candidate or f["imphash"] or "(Unavailable)"),("SHA-256",f["sha256"]),("SHA-1",f["sha1"]),("MD5",f["md5"])]
            if d["dotnet"]["present"]:hashes.append(("P/Invoke fingerprint",f["pinvoke_hash"] or "(Unavailable)"))
            if f["exphash"]:hashes.append(("EXPHASH",f["exphash"]))
            for i,(key,value) in enumerate(hashes):
                line=ttk.Frame(right,style="Panel.TFrame");line.pack(fill="x",pady=(0,4))
                # Stacked labels leave enough width for the complete hash on typical laptop screens.
                ttk.Label(line,text=key,style="PanelAccent.TLabel" if i==0 else "PanelMuted.TLabel").pack(anchor="w",pady=(0,2))
                field=ttk.Frame(line,style="Panel.TFrame");field.pack(fill="x")
                ent=ttk.Entry(field,style="Hash.TEntry",font=(self.mono_font,9),width=24);ent.insert(0,value);ent.configure(state="readonly");ent.pack(side="left",fill="x",expand=True)
                ttk.Button(field,text="Copy",width=5,style="Small.TButton",command=lambda x=value:self.copy(x),state="disabled" if value=="(Unavailable)" else "normal").pack(side="right",padx=(6,0))
            if candidate:note="Native IMPHASH unavailable. Experimental CLR candidate — MD5("+f["pestudio_imphash_input"]+"), validated on one reference only."
            else:note=f["imphash_status"]
            ttk.Label(right,text=note,style="PanelMuted.TLabel",wraplength=390).pack(anchor="w",pady=(2,0))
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
            if c in ("offset","rva","raw_offset") and isinstance(v,int):return hx(v)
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
            ttk.Button(win,text="Copy details",command=lambda:self.copy(details)).pack(pady=(0,8))
        def hexview(self):
            bar=ttk.Frame(self.view);bar.pack(fill="x",pady=(0,9))
            ttk.Label(bar,text="FILE OFFSET (HEX)",style="Muted.TLabel").pack(side="left")
            offset=ttk.Entry(bar,width=15,font=(self.mono_font,10));offset.insert(0,"0");offset.pack(side="left",padx=7)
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
                    with open(self.data["file"]["path"],"rb") as f:f.seek(start);raw=f.read(512)
                    offset.delete(0,"end");offset.insert(0,hex(start))
                    t.configure(state="normal");t.delete("1.0","end")
                    t.insert("end","OFFSET    "+" ".join(f"{i:02X}" for i in range(16))+"   ASCII\n","muted")
                    if not raw:t.insert("end","(End of file)","muted")
                    for i in range(0,len(raw),16):
                        b=raw[i:i+16];t.insert("end",f"{start+i:08X}  ","address")
                        t.insert("end",f'{" ".join(f"{x:02X}" for x in b):47}  ')
                        t.insert("end","|"+"".join(chr(x) if 32<=x<127 else "." for x in b)+"|\n","ascii")
                    t.configure(state="disabled")
                except (ValueError,OSError,OverflowError) as e:messagebox.showerror("Hex preview",str(e))
            ttk.Button(bar,text="Go",style="Accent.TButton",command=load).pack(side="left")
            ttk.Button(bar,text="‹ 512 bytes",command=lambda:load(-512)).pack(side="left",padx=6)
            ttk.Button(bar,text="512 bytes ›",command=lambda:load(512)).pack(side="left");offset.bind("<Return>",lambda e:load());load()
        def export_menu(self):
            if not self.data:messagebox.showinfo("Export","Analyze a PE file first.");return
            menu=tk.Menu(self.root,tearoff=0)
            for title,fmt in [("HTML report","html"),("Complete JSON","json"),("Text summary","txt"),("CSV — current table","csv")]:menu.add_command(label=title,command=lambda f=fmt:self.export(f))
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
    p.add_argument("file",nargs="?");p.add_argument("--cli",action="store_true",help="Analyze without GUI.");p.add_argument("--json",metavar="OUTPUT",help="Write complete JSON (- for stdout).");p.add_argument("--report",metavar="OUTPUT",help="Write standalone HTML report.");p.add_argument("--imphash","--pestudio-imphash",dest="imphash",action="store_true",help="Native IMPHASH, or empirical single-library CLR compatibility candidate if absent.");p.add_argument("--native-imphash",action="store_true",help="Strict native PE IMPHASH only.");p.add_argument("--pinvoke-hash",action="store_true",help="Print only the CLR P/Invoke fingerprint (not native IMPHASH).");p.add_argument("--compare",metavar="SECOND_PE",help="Compare two samples by static evidence.");p.add_argument("--yara",metavar="RULES",help="Scan with a local YARA source file (optional yara-python).");p.add_argument("--strings-min",type=int,default=5);p.add_argument("--version",action="version",version=VERSION)
    a=p.parse_args()
    if sum((a.imphash,a.native_imphash,a.pinvoke_hash))>1:p.error("Choose one hash extraction mode.")
    if (a.compare or a.yara) and (a.imphash or a.native_imphash or a.pinvoke_hash):p.error("Comparison/YARA cannot be combined with hash-only modes.")
    if a.pinvoke_hash:
        if not a.file:p.error("A file is required for --pinvoke-hash.")
        if a.json or a.report:p.error("--pinvoke-hash cannot be combined with --json or --report.")
        try:
            value,status=pinvoke_hash_file(a.file)
            if not value:print("NoctisTrace: "+status,file=sys.stderr);return 1
            print(value);return 0
        except (OSError,PEError) as e:print(f"NoctisTrace: {e}",file=sys.stderr);return 1
    if a.imphash or a.native_imphash:
        if not a.file:p.error("A file is required for IMPHASH.")
        if a.json or a.report:p.error("--imphash cannot be combined with --json or --report.")
        try:
            if a.native_imphash:
                value,status=imphash_file(a.file);kind="native"
            else:value,status,kind=compatible_imphash_file(a.file)
            if not value:print("NoctisTrace: "+status+". For .NET samples, try --pinvoke-hash.",file=sys.stderr);return 1
            if kind=="pestudio_clr_candidate":print("NoctisTrace: "+status+"; not a native PE IMPHASH.",file=sys.stderr)
            print(value);return 0
        except (OSError,PEError) as e:print(f"NoctisTrace: {e}",file=sys.stderr);return 1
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
    if a.cli or a.json or a.report or a.yara:
        if not a.file:p.error("A file is required for CLI analysis.")
        try:
            r=analyze(a.file,a.strings_min,a.yara)
            outputs=[Path(x).resolve() for x in (a.json,a.report) if x and x!="-"]
            if len(outputs)!=len(set(outputs)):raise PEError("Choose different output destinations.")
            for path in (a.json,a.report):
                if path and path!="-" and Path(path).resolve() in {Path(x).resolve() for x in [a.file,a.yara] if x}:raise PEError("Output must not overwrite the input file.")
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
