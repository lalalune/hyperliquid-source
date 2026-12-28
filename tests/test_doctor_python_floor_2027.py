"""doctor must not call a Python 3.10 host analysis-ready.

scripts/setup.sh refuses Python < 3.11 (and pins numpy 2.3.5, which
needs 3.11+), but doctor.report() gated analysis_ready on >= 3.10 and
the README promised 3.10+, so a 3.10 user passed `make doctor` and
then failed the documented setup.
"""
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import doctor


def _report_on(version):
    ok = lambda name, *a, **k: {"name": name, "available": True}
    with mock.patch.object(doctor, "probe", ok), \
         mock.patch.object(doctor, "probe_git_lfs",
                           lambda: {"name": "git-lfs", "available": True}), \
         mock.patch.object(doctor, "probe_gnu",
                           lambda n: {"name": n, "available": True}), \
         mock.patch.object(doctor, "locate_ghidra", lambda: None), \
         mock.patch.object(doctor.sys, "version_info", version):
        return doctor.report()


def test_python_310_is_not_analysis_ready():
    assert _report_on((3, 10, 14))["analysis_ready"] is False


def test_python_311_is_analysis_ready():
    assert _report_on((3, 11, 0))["analysis_ready"] is True
