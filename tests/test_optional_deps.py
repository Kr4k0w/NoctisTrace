"""Offline installer regressions; package-manager and pip calls are mocked."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, call
import optional_deps as deps

class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.app = self.root/"noctistrace"
        self.app.mkdir()
        (self.app/".noctistrace-owned").touch()
        (self.app/"noctistrace.py").touch()
        self.venv = self.app/"yara-venv"
        self.venv.mkdir()
        (self.venv/".noctistrace-owned").touch()
        self.cfg = self.venv/"pyvenv.cfg"
        self.cfg.write_text("home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.15.0\n")
        self.python = self.venv/"bin/python"

    def tearDown(self): self.temp.cleanup()

    def test_distro_detection(self):
        for info, expected in [
            ({"ID":"fedora"}, "fedora"), ({"ID":"nobara", "ID_LIKE":"fedora"}, "fedora"),
            ({"ID":"linuxmint", "ID_LIKE":"ubuntu debian"}, "debian"),
            ({"ID":"cachyos", "ID_LIKE":"arch"}, "arch"), ({"ID":"gentoo"}, "unknown")]:
            self.assertEqual(deps.distro_family(info), expected)

    def test_existing_valid_binding_never_reinstalled(self):
        with patch.object(deps,"smoke",return_value=True), patch.object(deps,"install_native") as native, patch.object(deps,"pip_install") as pip:
            self.assertTrue(deps.enable_one("yara",self.venv,self.python,"fedora","auto",False))
            native.assert_not_called(); pip.assert_not_called()

    def test_fedora_native_available_precedes_pip(self):
        with patch.object(deps,"smoke",return_value=False), patch.object(deps,"available",return_value=True), patch.object(deps,"install_native",return_value=True) as native, patch.object(deps,"expose_system",return_value=True), patch.object(deps,"pip_install") as pip:
            self.assertTrue(deps.enable_one("yara",self.venv,self.python,"fedora","auto",True))
            native.assert_called_once_with("fedora",["python3-yara"],True)
            pip.assert_not_called()

    def test_fedora_ssdeep_uses_pip_when_native_candidate_absent(self):
        with patch.object(deps,"smoke",return_value=False), patch.object(deps,"available") as available, patch.object(deps,"pip_install",return_value=True) as pip:
            self.assertTrue(deps.enable_one("ssdeep",self.venv,self.python,"fedora","auto",False))
            available.assert_not_called(); pip.assert_called_once_with(self.python,"ssdeep","fedora",False)

    def test_native_only_never_falls_back_to_pip(self):
        with patch.object(deps,"smoke",return_value=False), patch.object(deps,"available",return_value=False), patch.object(deps,"pip_install") as pip:
            self.assertFalse(deps.enable_one("tlsh",self.venv,self.python,"fedora","native",False))
            pip.assert_not_called()

    def test_pip_only_skips_native_binding(self):
        with patch.object(deps,"smoke",return_value=False), patch.object(deps,"available") as available, patch.object(deps,"pip_install",return_value=True):
            self.assertTrue(deps.enable_one("tlsh",self.venv,self.python,"fedora","pip",False))
            available.assert_not_called()

    def test_system_access_preserved_when_verified(self):
        with patch.object(deps,"smoke",return_value=True):
            self.assertTrue(deps.expose_system(self.venv,self.python,"tlsh"))
        self.assertIn("include-system-site-packages = true",self.cfg.read_text())
        self.assertIn("version = 3.15.0",self.cfg.read_text())

    def test_native_probe_failure_restores_config(self):
        original = self.cfg.read_text()
        with patch.object(deps,"smoke",return_value=False):
            self.assertFalse(deps.expose_system(self.venv,self.python,"tlsh"))
        self.assertEqual(self.cfg.read_text(),original)

    def test_owned_environment_required(self):
        (self.venv/".noctistrace-owned").unlink()
        with self.assertRaises(RuntimeError): deps.ensure_owned(self.app,self.venv)

    def test_noninteractive_no_sudo_without_yes(self):
        with patch.object(deps.shutil,"which",return_value="/usr/bin/test"), patch.object(deps.sys.stdin,"isatty",return_value=False), patch.object(deps,"run") as run:
            self.assertFalse(deps.install_native("fedora",["python3-yara"]))
            run.assert_not_called()

    def test_explicit_yes_uses_native_package_command(self):
        with patch.object(deps.shutil,"which",return_value="/usr/bin/test"), patch.object(deps,"run",return_value=subprocess.CompletedProcess([],0)) as run:
            self.assertTrue(deps.install_native("arch",["python-yara"],True))
            run.assert_called_once_with(["sudo","pacman","-S","--noconfirm","python-yara"])

    def test_build_missing_stops_when_native_prerequisites_declined(self):
        ok = subprocess.CompletedProcess([],0)
        bad = subprocess.CompletedProcess([],1)
        with patch.object(deps,"run",side_effect=[ok,bad]), patch.object(deps,"build_missing",return_value=["Python.h"]), patch.object(deps,"install_native",return_value=False) as native:
            self.assertFalse(deps.pip_install(self.python,"tlsh","fedora",False))
            native.assert_called_once_with("fedora",("python3-devel","gcc-c++"),False)

    def test_lief_wheels_only(self):
        ok=subprocess.CompletedProcess([],0)
        bad=subprocess.CompletedProcess([],1)
        with patch.object(deps,"run",side_effect=[ok,bad]), patch.object(deps,"build_missing") as build, patch.object(deps,"install_native") as native:
            self.assertFalse(deps.pip_install(self.python,"lief","fedora",False))
            build.assert_not_called();native.assert_not_called()

    def test_ssdeep_uses_temporary_build_environment(self):
        calls=[]
        def fake_run(args, **kwargs):
            args=list(map(str,args));calls.append(args)
            if "--only-binary=:all:" in args: return subprocess.CompletedProcess(args,1)
            if "wheel" in args and "--wheel-dir" in args:
                (Path(args[args.index("--wheel-dir")+1])/"ssdeep-3.4-cp315-linux_x86_64.whl").touch()
            return subprocess.CompletedProcess(args,0)
        with patch.object(deps,"run",side_effect=fake_run), patch.object(deps,"build_missing",return_value=[]), patch.object(deps,"smoke",return_value=True):
            self.assertTrue(deps.pip_install(self.python,"ssdeep","fedora",False))
        pin = next(c for c in calls if "setuptools<82" in c)
        self.assertNotEqual(pin[0],str(self.python))
        self.assertTrue(any("--no-build-isolation" in x for x in calls))
        self.assertTrue(any(x[0]==str(self.python) and any(y.endswith(".whl") for y in x) for x in calls))
        self.assertFalse(Path(pin[0]).parent.parent.exists())

    def test_failed_second_dependency_keeps_ready_marker(self):
        marker = self.venv/".noctistrace-ready"
        marker.touch()
        with patch.dict(os.environ,{"XDG_DATA_HOME":str(self.root)}), patch.object(deps.os,"geteuid",return_value=1000), patch.object(deps,"ensure_venv",return_value=self.python), patch.object(deps,"enable_one",side_effect=[True,False]), patch.object(deps,"smoke",side_effect=[True,False]):
            self.assertEqual(deps.main(["both"]),1)
        self.assertTrue(marker.is_file())

    def test_check_mode_has_no_install_side_effect(self):
        with patch.dict(os.environ,{"XDG_DATA_HOME":str(self.root)}), patch.object(deps,"smoke",return_value=False), patch.object(deps,"ensure_venv") as ensure, patch.object(deps,"install_native") as native:
            self.assertEqual(deps.main(["all","--check"]),1)
            ensure.assert_not_called(); native.assert_not_called()
        self.assertFalse((self.venv/".noctistrace-ready").exists())

if __name__ == "__main__":
    unittest.main()
