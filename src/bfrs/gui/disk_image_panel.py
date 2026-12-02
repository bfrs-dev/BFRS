"""Disk Image Finder desktop panel. Long operations run in a Qt worker."""
from pathlib import Path
from threading import Event
import time

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel,
    QLineEdit, QMessageBox, QProgressBar, QPushButton, QTableWidget, QSpinBox,
    QTableWidgetItem, QVBoxLayout, QWidget, QAbstractItemView,
)

from bfrs.application.disk_image_view import PAGE, read_page, export_checkpoint_row, export_archive_row
from bfrs.tools.disk_image_checkpoint import main as raw_main
from bfrs.tools.disk_image_finder import main as finder_main
from bfrs.tools.disk_image_archives import scan as archive_scan, MIB
from bfrs.tools.disk_image_mft_report import correlate
from bfrs.tools.disk_image_recursive import main as recursive_main


class ImageTask(QThread):
    progress = Signal(object)
    result = Signal(object)
    failed = Signal(str)

    def __init__(self, operation, parent=None):
        super().__init__(parent)
        self.operation = operation
        self.stop = Event()
        self.last = 0.0
        self.baseline = None

    def update(self, row):
        now = time.monotonic()
        if "scanned_bytes" in row:
            phase = (row.get("phase"), row.get("node"))
            if self.baseline is None or self.baseline[2] != phase or row["scanned_bytes"] < self.baseline[1]:
                self.baseline = (now, row["scanned_bytes"], phase)
            elapsed = max(now - self.baseline[0], 0.001)
            row = {**row, "speed": (row["scanned_bytes"] - self.baseline[1]) / elapsed / MIB}
        if now - self.last >= .2 or row.get("total_bytes", -1) == row.get("scanned_bytes", -2):
            self.last = now
            self.progress.emit(row)

    def run(self):
        try:
            self.result.emit(self.operation(self))
        except (Exception, SystemExit) as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class DiskImagePanel(QWidget):
    idle = Signal()
    wallet_source = Signal(str)

    def __init__(self, language="pl", parent=None):
        super().__init__(parent)
        self.language = language
        self.worker = None
        self.report = None
        self.page = None
        self.exported = None
        self.pending_load = False
        self.stoppable = False
        self.source = QLineEdit()
        self.output = QLineEdit()
        self.mode = QComboBox()
        for code in ("raw", "folder", "archive", "mft", "recursive"):
            self.mode.addItem(code, code)
        self.validate = QCheckBox()
        self.validate.setChecked(True)
        self.resume = QCheckBox()
        self.depth = QSpinBox()
        self.depth.setRange(0, 8)
        self.depth.setValue(2)
        self.nodes = QSpinBox()
        self.nodes.setRange(1, 1024)
        self.nodes.setValue(32)
        self.budget = QSpinBox()
        self.budget.setRange(1, 1048576)
        self.budget.setValue(8192)
        self.budget.setSuffix(' MiB')
        self.scan_budget = QSpinBox()
        self.scan_budget.setRange(1, 16777216)
        self.scan_budget.setValue(524288)
        self.scan_budget.setSuffix(' MiB')
        self.carve = QCheckBox()
        self.source_file = QPushButton()
        self.source_folder = QPushButton()
        self.choose_output = QPushButton()
        self.start = QPushButton()
        self.stop = QPushButton()
        self.open = QPushButton()
        self.previous = QPushButton()
        self.next = QPushButton()
        self.apply_filter = QPushButton()
        self.export = QPushButton()
        self.wallet = QPushButton()
        self.format_filter = QLineEdit()
        self.status_filter = QLineEdit()
        self.progress = QProgressBar()
        self.info = QLabel()
        self.page_info = QLabel()
        self.info.setWordWrap(True)
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.table = QTableWidget(0, 7)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.mode_label, self.source_label, self.output_label = QLabel(), QLabel(), QLabel()
        form.addRow(self.mode_label, self.mode)
        src = QHBoxLayout()
        for w in (self.source, self.source_file, self.source_folder):
            src.addWidget(w)
        form.addRow(self.source_label, src)
        dst = QHBoxLayout()
        dst.addWidget(self.output)
        dst.addWidget(self.choose_output)
        form.addRow(self.output_label, dst)
        form.addRow(self.validate)
        form.addRow(self.resume)
        self.depth_label, self.nodes_label, self.budget_label, self.scan_budget_label = QLabel(), QLabel(), QLabel(), QLabel()
        form.addRow(self.depth_label, self.depth)
        form.addRow(self.nodes_label, self.nodes)
        form.addRow(self.budget_label, self.budget)
        form.addRow(self.scan_budget_label, self.scan_budget)
        form.addRow(self.carve)
        layout.addLayout(form)
        layout.addWidget(self.note)
        actions = QHBoxLayout()
        for w in (self.start, self.stop, self.open):
            actions.addWidget(w)
        layout.addLayout(actions)
        layout.addWidget(self.progress)
        layout.addWidget(self.info)
        filters = QHBoxLayout()
        for w in (self.format_filter, self.status_filter, self.apply_filter):
            filters.addWidget(w)
        layout.addLayout(filters)
        layout.addWidget(self.table, 1)
        footer = QHBoxLayout()
        for w in (self.previous, self.next, self.export, self.wallet):
            footer.addWidget(w)
        layout.addLayout(footer)
        layout.addWidget(self.page_info)
        self.source_file.clicked.connect(self._choose_file)
        self.source_folder.clicked.connect(self._choose_folder)
        self.choose_output.clicked.connect(self._choose_output)
        self.start.clicked.connect(self.start_scan)
        self.stop.clicked.connect(self.request_stop)
        self.open.clicked.connect(self._open_report)
        self.previous.clicked.connect(lambda: self.load_page(max(0, self.page["offset"] - PAGE)))
        self.next.clicked.connect(lambda: self.load_page(self.page["offset"] + PAGE))
        self.apply_filter.clicked.connect(lambda: self.load_page(0))
        self.export.clicked.connect(self.export_selected)
        self.wallet.clicked.connect(self._send_wallet)
        self.mode.currentIndexChanged.connect(self._controls)
        self.table.itemSelectionChanged.connect(self._controls)
        self.set_language(language)
        self._controls()

    @property
    def busy(self):
        return self.worker is not None

    def tr2(self, pl, en):
        return pl if self.language == "pl" else en

    def set_language(self, language):
        self.language = language
        for widget, pl, en in (
            (self.mode_label, "Tryb", "Mode"), (self.source_label, "Źródło", "Source"),
            (self.output_label, "Plik raportu / checkpoint", "Report / checkpoint file"),
            (self.source_file, "Plik", "File"), (self.source_folder, "Katalog", "Folder"),
            (self.choose_output, "Wybierz", "Browse"),
            (self.validate, "Walidacja struktur i partycji głównych", "Validate structures and host partitions"),
            (self.resume, "Wznów istniejący checkpoint", "Resume existing checkpoint"),
            (self.depth_label, "Głębokość", "Depth"), (self.nodes_label, "Limit obrazów", "Node limit"),
            (self.budget_label, "Limit eksportu", "Export budget"), (self.scan_budget_label, "Limit skanowania", "Scan budget"),
            (self.carve, "Eksportuj niepotwierdzone zakresy surowe", "Export unconfirmed raw ranges"),
            (self.start, "Rozpocznij", "Start"), (self.stop, "Zatrzymaj", "Stop"),
            (self.open, "Otwórz raport", "Open report"), (self.previous, "Poprzednia", "Previous"),
            (self.next, "Następna", "Next"), (self.apply_filter, "Filtruj", "Filter"),
            (self.export, "Eksportuj wybrane dane", "Export selected data"),
            (self.wallet, "Skanuj eksport w BFRS", "Scan export in BFRS"),
            (self.note, "Checkpoint tylko dla skanu surowego. Eksport zakresu nie potwierdza kompletności obrazu.",
             "Checkpoint only for raw scans. Range export does not certify a complete image."),
        ):
            widget.setText(self.tr2(pl, en))
        for index, pair in enumerate((("Obraz surowy", "Raw image"), ("Pliki i katalogi", "Files and folders"),
                                      ("Archiwa ZIP / wykrywanie RAR i 7z", "ZIP archives / identify RAR and 7z"),
                                      ("MFT – analiza checkpointu", "MFT – analyze checkpoint"),
                                      ("Skan rekurencyjny", "Recursive scan"))):
            self.mode.setItemText(index, self.tr2(*pair))
        self.format_filter.setPlaceholderText(self.tr2("Format, np. FAT32", "Format, e.g. FAT32"))
        self.status_filter.setPlaceholderText(self.tr2("Status, np. METADATA_VALIDATED", "Status, e.g. METADATA_VALIDATED"))
        self.table.setHorizontalHeaderLabels([self.tr2(*p) for p in (
            ("Format", "Format"), ("Status", "Status"), ("Offset / wpis", "Offset / member"),
            ("Rozmiar", "Size"), ("MFT", "MFT"), ("Alokacja / zaufanie", "Allocation / trust"),
            ("Źródło / ścieżka", "Source / path"))])
        self._controls()

    def _selected(self):
        index = self.table.currentRow()
        if self.page and 0 <= index < len(self.page["rows"]):
            return self.page["rows"][index]
        return {}

    def _controls(self, *_):
        idle = not self.busy
        raw = self.mode.currentData() == "raw"
        for w in (self.mode, self.source, self.output, self.source_file, self.choose_output,
                  self.start, self.open, self.format_filter, self.status_filter):
            w.setEnabled(idle)
        self.source_folder.setEnabled(idle and self.mode.currentData() in ("folder", "archive"))
        recursive = self.mode.currentData() == "recursive"
        for w in (self.depth, self.nodes, self.budget, self.scan_budget, self.carve,
                  self.depth_label, self.nodes_label, self.budget_label, self.scan_budget_label):
            w.setVisible(recursive)
            w.setEnabled(idle and recursive)
        if recursive:
            self.output_label.setText(self.tr2("Nowy katalog wyników", "New output directory"))
            self.note.setText(self.tr2("ZIP: automatyczny eksport kandydatów. Surowe zakresy opcjonalne. Brak wznowienia kolejki.", "ZIP: automatic candidate export. Raw ranges optional. No queue resume."))
        else:
            self.output_label.setText(self.tr2("Plik raportu / checkpoint", "Report / checkpoint file"))
        if self.mode.currentData() == "mft":
            self.note.setText(self.tr2("Wskaż checkpoint Disk Image Finder (.sqlite). MFT odczytuje metadane oryginalnego obrazu; usunięte rekordy mogą być nieaktualne.", "Select a Disk Image Finder checkpoint (.sqlite). MFT reads the original image metadata; deleted records may be stale."))
        elif not recursive:
            self.note.setText(self.tr2("Checkpoint tylko dla skanu surowego. Eksport zakresu nie potwierdza kompletności obrazu.", "Checkpoint only for raw scans. Range export does not certify a complete image."))
        self.validate.setEnabled(idle and raw)
        self.resume.setEnabled(idle and raw)
        self.stop.setEnabled(not idle and self.stoppable and not self.worker.stop.is_set())
        self.apply_filter.setEnabled(idle and self.report is not None)
        self.previous.setEnabled(idle and bool(self.page and self.page["offset"] > 0))
        self.next.setEnabled(idle and bool(self.page and self.page["has_next"]))
        row = self._selected()
        raw_export = bool(self.report and self.report.suffix.casefold() == ".sqlite"
                          and row.get("status") == "METADATA_VALIDATED" and row.get("declared_bytes"))
        zip_export = bool(row.get("format") == "ZIP" and row.get("status") == "PREFIX_INSPECTED"
                          and row.get("findings") and row.get("size"))
        self.export.setEnabled(idle and (raw_export or zip_export))
        self.wallet.setEnabled(idle and (self.exported is not None or self._recursive_export(row) is not None))

    def _choose_file(self):
        path, _ = QFileDialog.getOpenFileName(self, filter="SQLite (*.sqlite)" if self.mode.currentData() == "mft" else "All files (*)")
        if path:
            self.source.setText(path)

    def _choose_folder(self):
        path = QFileDialog.getExistingDirectory(self)
        if path:
            self.source.setText(path)

    def _choose_output(self):
        if self.mode.currentData() == 'recursive':
            parent = QFileDialog.getExistingDirectory(self)
            if parent:
                self.output.setText(str(Path(parent) / 'BFRS-recursive'))
            return
        raw = self.mode.currentData() == "raw"
        ext = "sqlite" if raw else "jsonl"
        if raw and self.resume.isChecked():
            path, _ = QFileDialog.getOpenFileName(self, filter="SQLite (*.sqlite)")
        else:
            path, _ = QFileDialog.getSaveFileName(self, filter=f"*.{ext}")
        if path:
            self.output.setText(path if Path(path).suffix.casefold() == "." + ext else path + "." + ext)

    def _task(self, operation, callback, *, stoppable=False):
        self.stoppable = stoppable
        self.worker = ImageTask(operation, self)
        self.worker.progress.connect(self._progress)
        self.worker.result.connect(callback)
        self.worker.failed.connect(self._failed)
        self.worker.finished.connect(self._finished)
        self._controls()
        self.worker.start()

    def start_scan(self):
        if self.busy:
            return
        if not self.source.text().strip() or not self.output.text().strip():
            self.info.setText(self.tr2("Wskaż źródło i raport.", "Select source and report."))
            return
        source = Path(self.source.text()).resolve()
        output = Path(self.output.text()).resolve()
        mode = self.mode.currentData()
        validate = self.validate.isChecked()
        depth, nodes, budget, scan_budget, carve = self.depth.value(), self.nodes.value(), self.budget.value(), self.scan_budget.value(), self.carve.isChecked()
        if mode == "raw":
            if not source.is_file() or output.suffix.casefold() != ".sqlite":
                self.info.setText(self.tr2("Wymagany plik źródłowy i checkpoint .sqlite.", "Select a source file and .sqlite checkpoint."))
                return
            if output.exists() != self.resume.isChecked():
                self.info.setText(self.tr2("Sprawdź opcję wznowienia i istnienie checkpointu.", "Check resume option and checkpoint existence."))
                return
        elif mode == "recursive":
            if not source.is_file() or output.exists() or not output.parent.is_dir():
                self.info.setText(self.tr2("Wskaż plik źródłowy i nowy katalog wyników.", "Select a source file and new output directory."))
                return
        elif mode == "mft" and (not source.is_file() or source.suffix.casefold() != ".sqlite"):
            self.info.setText(self.tr2("Wskaż checkpoint Disk Image Finder.", "Select a Disk Image Finder checkpoint."))
            return
        elif (not (source.is_file() or source.is_dir()) or output.exists()
              or output.suffix.casefold() != ".jsonl"):
            self.info.setText(self.tr2("Wymagane źródło i nowy raport .jsonl.", "Select a source and new .jsonl report."))
            return
        if source == output or source in output.parents:
            self.info.setText(self.tr2("Raport musi znajdować się poza źródłem.", "Report must be outside source."))
            return
        self.report, self.page, self.exported = None, None, None
        self.table.setRowCount(0)
        self.page_info.clear()
        self.progress.setRange(0, 0)
        self.info.setText(self.tr2("Skanowanie...", "Scanning..."))

        def operation(task):
            if mode == "raw":
                args = [str(source), "--checkpoint", str(output)]
                if validate:
                    args.append("--validate")
                code = raw_main(args, should_stop=task.stop.is_set, progress=task.update)
            elif mode == "folder":
                code = finder_main([str(source), "--out", str(output)],
                                   should_stop=task.stop.is_set, progress_callback=task.update)
            elif mode == "recursive":
                args = [str(source), "--workdir", str(output), "--max-depth", str(depth),
                        "--max-nodes", str(nodes), "--max-export-mib", str(budget), "--max-scan-mib", str(scan_budget)]
                if carve:
                    args.append("--carve-raw")
                code = recursive_main(args, should_stop=task.stop.is_set, progress=task.update)
                return code, output / "recursive.jsonl"
            elif mode == "mft":
                code = correlate(source, output, should_stop=task.stop.is_set, progress=task.update)
            else:
                code = archive_scan(source, output, minimum=16*MIB, budget=64*MIB,
                                    optional=False, should_stop=task.stop.is_set, progress=task.update)
            return code, output

        self._task(operation, self._scan_done, stoppable=True)

    def _progress(self, values):
        if values.get("phase") == "mft":
            total, pos = values.get("total_records"), values["items"]
            self.progress.setRange(0, 1000 if total else 0)
            if total:
                self.progress.setValue(min(1000, int(1000 * pos / total)))
            self.info.setText(f"MFT: {pos:,} / {total if total is not None else '?'}")
        elif "scanned_bytes" in values:
            total = values["total_bytes"]
            pos = values["scanned_bytes"]
            self.progress.setRange(0, 1000)
            self.progress.setValue(int(1000 * pos / total) if total else 1000)
            phase = values.get("phase", "")
            self.info.setText(f"{phase} {pos:,} / {total:,} B | {values['speed']:.1f} MiB/s")
        else:
            self.info.setText(f"Items: {values['items']:,} | Hits: {values['hits']:,} | Errors: {values['errors']:,}")

    def request_stop(self):
        if self.worker and self.stoppable:
            self.worker.stop.set()
            self._controls()

    def _scan_done(self, result):
        code, path = result
        self.progress.setRange(0, 1000)
        if code == 0:
            self.progress.setValue(1000)
        self.info.setText(self.tr2("Zakończono", "Finished") if code == 0 else
                          self.tr2("Przerwano — zachowano zapisane wyniki", "Stopped — saved results retained") if code == 130
                          else self.tr2("Błąd lub ograniczenia skanu", "Scan error or limitations"))
        if path.is_file() and (code in (0, 130) or path.suffix.casefold() == ".jsonl"):
            self.report = path
            self.pending_load = True

    def _failed(self, message):
        self.info.setText(message)
        self.progress.setRange(0, 1000)

    def _finished(self):
        worker, self.worker = self.worker, None
        worker.deleteLater()
        self._controls()
        if self.pending_load:
            self.pending_load = False
            self.load_page(0)
        else:
            self.idle.emit()

    def _open_report(self):
        path, _ = QFileDialog.getOpenFileName(self, filter="Disk images (*.sqlite *.jsonl)")
        if path:
            self.report = Path(path)
            self.exported = None
            self.page = None
            self.table.setRowCount(0)
            self.load_page(0)

    def load_page(self, offset):
        if self.busy or self.report is None:
            return
        path = self.report
        fmt, status = self.format_filter.text().strip(), self.status_filter.text().strip()
        self._task(lambda task: read_page(path, offset, fmt, status), self._show_page)

    def _show_page(self, page):
        self.page = page
        self.table.setRowCount(len(page["rows"]))
        for index, row in enumerate(page["rows"]):
            mft = row.get("mft_record")
            allocation = "" if "allocated" not in row else ("ALLOCATED" if row["allocated"] else "DELETED")
            trust = row.get("extent_trust", "")
            path = row.get("output") or row.get("path") or row.get("filename") or row.get("member") or row.get("source") or row.get("archive") or row.get("error", "")
            if row.get("partial_path"):
                path = "[partial] " + str(path)
            if row.get("type") == "mft_index":
                path = "; ".join(row.get("diagnostics", []))
            status = row.get("status", row.get("reason", ""))
            if row.get("type") == "file_association":
                status += " / " + row.get("image_status", "")
            elif row.get("image_status"):
                status = row["image_status"]
            values = (row.get("kind", row.get("format", row.get("type", ""))), status,
                      row.get("offset", row.get("member_index", "")),
                      row.get("logical_size", row.get("declared_bytes", row.get("size", row.get("bytes", "")))),
                      "" if mft is None else f"{mft}:{row.get('sequence', '?')}",
                      " / ".join(x for x in (allocation, trust) if x), path)
            for col, value in enumerate(values):
                item = QTableWidgetItem("" if value is None else str(value))
                item.setToolTip(str(value) if value is not None else "")
                self.table.setItem(index, col, item)
        self.page_info.setText(f"{page['offset'] + 1 if page['rows'] else 0}–{page['offset'] + len(page['rows'])}")

    def export_selected(self):
        row = dict(self._selected())
        is_zip = row.get("type") == "member" and row.get("format") == "ZIP"
        size = row.get("size") if is_zip else row.get("declared_bytes")
        if not isinstance(size, int) or size <= 0 or self.report is None:
            return
        if QMessageBox.question(self, self.tr2("Eksport zakresu", "Export range"),
                self.tr2(f"Zapisać {size:,} bajtów? Obraz może być niekompletny.",
                         f"Export {size:,} bytes? Image may be incomplete.")) != QMessageBox.StandardButton.Yes:
            return
        output, _ = QFileDialog.getSaveFileName(self, filter="Image (*.img)")
        if output:
            report = self.report
            exporter = export_archive_row if is_zip else export_checkpoint_row
            self._task(lambda task: exporter(report, row, output, size), self._export_done)

    def _export_done(self, result):
        self.exported = result["output"]
        self.info.setText(f"SHA-256: {result['sha256']}")

    def _recursive_export(self, row):
        if row.get("type") != "export" or self.report is None:
            return None
        path = Path(row.get("output", "")).resolve()
        if path.parent != self.report.resolve().parent or not path.is_file():
            return None
        return str(path)

    def _send_wallet(self):
        path = self._recursive_export(self._selected()) or self.exported
        if path:
            self.wallet_source.emit(path)
