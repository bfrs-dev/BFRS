# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files


ROOT = Path.cwd()
DATAS = collect_data_files("bfrs.recovery.mnemonic", include_py_files=False)

analysis = Analysis(
    [str(ROOT / "src" / "bfrs" / "gui" / "app.py")],
    pathex=[str(ROOT / "src")],
    binaries=[],
    datas=DATAS,
    hiddenimports=["bfrs.application.document_inventory", "bfrs.gui.inventory_panel",
                   "bfrs.gui.inventory_browser", "bfrs.application.inventory_view",
                   "bfrs.recovery.container_inventory", "bfrs.recovery.seven_zip_inventory",
                   "bfrs.recovery.pdf_inventory", "bfrs.recovery.ppt_inventory", "olefile",
                   "bfrs.gui.raw_zip_panel", "bfrs.application.raw_zip_view",
                   "bfrs.recovery.raw_zip_inventory", "bfrs.recovery.archive_name_hints",
                   "bfrs.recovery.raw_efs_inventory", "bfrs.gui.disk_image_panel",
                   "bfrs.application.disk_image_view", "bfrs.tools.disk_image_finder",
                   "bfrs.tools.disk_image_checkpoint", "bfrs.tools.disk_image_validation",
                   "bfrs.tools.disk_image_archives", "bfrs.tools.disk_image_mft",
                   "bfrs.tools.disk_image_mft_report", "bfrs.tools.disk_image_recursive"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(analysis.pure)

exe = EXE(
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name="BFRS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(ROOT / "packaging" / "bfrs.ico"),
)

collection = COLLECT(
    exe,
    analysis.binaries,
    analysis.datas,
    strip=False,
    upx=False,
    name="BFRS",
)
