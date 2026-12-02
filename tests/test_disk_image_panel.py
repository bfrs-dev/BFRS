"""Exercise actual desktop panel with synthetic sources."""
import os
import time
import threading
import zipfile

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")
from PySide6.QtWidgets import QApplication
from bfrs.gui import disk_image_panel as module


@pytest.fixture
def app():
    return QApplication.instance() or QApplication([])


def wait_idle(app, panel, timeout=15):
    deadline = time.monotonic() + timeout
    while panel.busy and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(.01)
    app.processEvents()
    assert not panel.busy


def qcow():
    return b"QFI\xfb\x00\x00\x00\x02" + bytes(504)


def test_raw_scan_and_resume(tmp_path, app):
    source = tmp_path / "source.img"
    source.write_bytes(qcow())
    panel = module.DiskImagePanel()
    try:
        panel.source.setText(str(source))
        panel.output.setText(str(tmp_path / "scan.sqlite"))
        panel.start_scan()
        wait_idle(app, panel)
        assert panel.page is not None, panel.info.text()
        hit, = panel.page["rows"]
        assert hit["kind"] == "QCOW"
        assert hit["status"] == "SIGNATURE_ONLY"
        assert panel.progress.value() == 1000
        panel.resume.setChecked(True)
        panel.start_scan()
        wait_idle(app, panel)
        assert len(panel.page["rows"]) == 1
        assert source.read_bytes() == qcow()
    finally:
        panel.request_stop()
        wait_idle(app, panel)
        panel.close()


def test_archive_scan(tmp_path, app):
    source = tmp_path / "backup.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("pendrive.img", qcow())
    panel = module.DiskImagePanel()
    try:
        panel.mode.setCurrentIndex(panel.mode.findData("archive"))
        panel.source.setText(str(source))
        panel.output.setText(str(tmp_path / "archive.jsonl"))
        panel.start_scan()
        wait_idle(app, panel)
        assert panel.page is not None, panel.info.text()
        hit, = panel.page["rows"]
        assert hit["kind"] == "QCOW"
        assert hit["member"] == "pendrive.img"
        panel.table.selectRow(0)
        assert panel.export.isEnabled()
    finally:
        panel.request_stop()
        wait_idle(app, panel)
        panel.close()


def test_stop_request(tmp_path, app, monkeypatch):
    source = tmp_path / "source.img"
    source.write_bytes(qcow())
    entered = threading.Event()
    stopped = threading.Event()

    def fake_scan(args, *, should_stop, progress):
        entered.set()
        deadline = time.monotonic() + 5
        while not should_stop() and time.monotonic() < deadline:
            time.sleep(.005)
        if should_stop():
            stopped.set()
        return 130

    monkeypatch.setattr(module, "raw_main", fake_scan)
    panel = module.DiskImagePanel()
    try:
        panel.source.setText(str(source))
        panel.output.setText(str(tmp_path / "scan.sqlite"))
        panel.start_scan()
        assert entered.wait(5)
        panel.request_stop()
        wait_idle(app, panel)
        assert stopped.is_set()
        assert not panel.stop.isEnabled()
    finally:
        panel.request_stop()
        wait_idle(app, panel)
        panel.close()


def test_mft_mode_reads_checkpoint_and_reports_no_ntfs(tmp_path, app):
    from bfrs.tools.disk_image_checkpoint import identity, Journal
    source = tmp_path / "source.img"
    source.write_bytes(bytes(1024))
    checkpoint = tmp_path / "scan.sqlite"
    journal = Journal(checkpoint, identity(source, True))
    journal.append(0, 1024, [])
    journal.close()
    original = checkpoint.read_bytes()
    panel = module.DiskImagePanel()
    try:
        panel.mode.setCurrentIndex(panel.mode.findData("mft"))
        assert not panel.source_folder.isEnabled()
        panel.source.setText(str(checkpoint))
        panel.output.setText(str(tmp_path / "mft.jsonl"))
        panel.start_scan()
        wait_idle(app, panel)
        assert panel.page is not None, panel.info.text()
        hit, = panel.page["rows"]
        assert hit["status"] == "NO_HOST_NTFS"
        assert not panel.export.isEnabled()
        assert checkpoint.read_bytes() == original
    finally:
        panel.request_stop()
        wait_idle(app, panel)
        panel.close()


def test_recursive_gui_export_and_handoff(tmp_path, app):
    source = tmp_path / "backup.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("pendrive.img", qcow())
    panel = module.DiskImagePanel()
    selected = []
    panel.wallet_source.connect(selected.append)
    try:
        panel.mode.setCurrentIndex(panel.mode.findData("recursive"))
        assert panel.depth.isEnabled()
        assert panel.depth.value() == 2
        assert not panel.carve.isChecked()
        panel.source.setText(str(source))
        output = tmp_path / "recursive"
        panel.output.setText(str(output))
        panel.start_scan()
        wait_idle(app, panel)
        assert panel.page is not None, panel.info.text()
        idx, hit = next((i, r) for i, r in enumerate(panel.page["rows"]) if r["type"] == "export")
        panel.table.selectRow(idx)
        assert panel.wallet.isEnabled()
        panel._send_wallet()
        assert selected == [hit["output"]]
        assert (output / module.Path(hit["output"]).name).read_bytes() == qcow()
    finally:
        panel.request_stop()
        wait_idle(app, panel)
        panel.close()
