"""GUI smoke test with synthetic PE bytes. Requires a working X11 display (or Linux desktop)."""
import os
import random
import struct
import tempfile
import unittest
from pathlib import Path
from test_engine import fixture
from noctistrace import gui
from triage_engine import compare_analyses

def visual_fixture():
    """Three-section synthetic PE fixture with diverse static entropy; no real malware."""
    d=bytearray(fixture())
    sec=0x98+240
    struct.pack_into("<H",d,0x86,3)
    struct.pack_into("<I",d,0x98+56,0x4000)
    d.extend(b"\0"*0x2000)
    for i,(name,va,raw,flags) in enumerate([
        (b".rdata\0\0",0x2000,0x1400,0x40000040),
        (b".data\0\0\0",0x3000,0x2400,0xC0000040)],1):
        pos=sec+i*40
        d[pos:pos+8]=name
        struct.pack_into("<IIII",d,pos+8,0x1000,va,0x1000,raw)
        struct.pack_into("<I",d,pos+36,flags)
    rng=random.Random(812)
    d[0x1400:0x2400]=bytes(rng.randrange(256) for _ in range(0x1000))
    d[0x2400:0x2800]=b"NoctisTrace synthetic demo\0".ljust(0x400,b"\0")
    return bytes(d)

@unittest.skipUnless(os.environ.get("DISPLAY"),"GUI smoke test requires an X11 display")
class GUISmokeTest(unittest.TestCase):
    def test_all_views_themes_selection_filter_and_clipboard(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"synthetic-demo.exe"; path.write_bytes(visual_fixture())
            errors=[]; ready=[False]
            def launch(root,app):
                def failed(exc,value,tb):
                    errors.append(value)
                root.report_callback_exception=failed
                def exercise():
                    if not app.data:
                        root.after(80,exercise);return
                    try:
                        ready[0]=True
                        self.assertEqual(app.phase.get(),"ANALYZED")
                        self.assertIn("NoctisTrace",root.title())
                        self.assertEqual(app.logo.width(),56)
                        self.assertEqual(app.welcome_logo.width(),128)
                        self.assertEqual(len(app.data["sections"]),3)
                        self.assertEqual(len(app.views),34)
                        # Use a predictable size for visual review. Do not execute the synthetic PE.
                        root.geometry("1440x900+0+0");root.update()
                        # Actual application screenshot for optional documentation, never a mock.
                        capture=os.environ.get("NOCTISTRACE_GUI_CAPTURE")
                        if capture:
                            from PIL import ImageGrab
                            root.update()
                            x,y=root.winfo_rootx(),root.winfo_rooty()
                            ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height()),xdisplay=os.environ["DISPLAY"]).save(capture)
                        for view in app.views:
                            app.navigate(view);root.update_idletasks()
                        if capture:
                            app.navigate("Indicators");root.update();ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height()),xdisplay=os.environ["DISPLAY"]).save(str(Path(capture).with_name("noctistrace-indicators-preview.png")))
                        app.navigate("Imports");app.search.set("VirtualAllocEx");app.apply_filter()
                        self.assertEqual(len(app.filtered),1)
                        app.tree.selection_set("0");app.copy_row()
                        self.assertIn("VirtualAllocEx",root.clipboard_get())
                        app.show_comparison(compare_analyses(app.data,app.data),str(path),str(path));root.update_idletasks()
                        for window in root.winfo_children():
                            if window.winfo_class()=="Toplevel":window.destroy()
                        app.navigate("Overview");app.toggle_theme();root.update_idletasks()
                        self.assertEqual(app.theme,"light")
                        if capture:
                            root.update();ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height()),xdisplay=os.environ["DISPLAY"]).save(str(Path(capture).with_name("noctistrace-light-preview.png")))
                        app.navigate("Entropy map");root.update_idletasks()
                        app.toggle_theme();app.navigate("Overview")
                        root.geometry("1024x650+0+0");root.update()
                        self.assertEqual(app.theme,"dark")
                        app.navigate("Overview");root.update()
                        if capture:
                            ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height()),xdisplay=os.environ["DISPLAY"]).save(str(Path(capture).with_name("noctistrace-compact-preview.png")))
                    except Exception as exc:errors.append(exc)
                    finally:root.destroy()
                root.after(200,exercise)
                root.after(12000,lambda: (errors.append(RuntimeError("GUI test timed out")),root.destroy()))
            gui(str(path),_exercise=launch)
            self.assertTrue(ready[0])
            self.assertFalse(errors,errors)
            self.assertEqual(path.read_bytes(),visual_fixture())

if __name__=="__main__":unittest.main()
