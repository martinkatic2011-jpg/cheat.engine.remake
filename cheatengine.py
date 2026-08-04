import sys
import ctypes
from ctypes import wintypes
import struct
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTableWidget, QTableWidgetItem, QComboBox, QLineEdit, QPushButton,
    QLabel, QHeaderView, QTabWidget, QCheckBox, QMessageBox, QGroupBox
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtWidgets import QApplication, QMainWindow
from PyQt6.QtGui import QIcon

# --- Win32 API Definitions ---
PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT = 0x1000
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READWRITE = 0x40

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", wintypes.LPVOID),
        ("AllocationBase", wintypes.LPVOID),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]

# --- Memory Scanner Engine Thread ---
class ScanWorker(QThread):
    finished = pyqtSignal(list)
    progress = pyqtSignal(str)

    def __init__(self, pid, data_type, scan_value, scan_type, previous_results=None):
        super().__init__()
        self.pid = pid
        self.data_type = data_type
        self.scan_value = scan_value
        self.scan_type = scan_type  # 'exact', 'changed', 'unchanged'
        self.previous_results = previous_results or []

    def get_type_format(self):
        formats = {'int': ('i', 4), 'float': ('f', 4), 'double': ('d', 8)}
        return formats.get(self.data_type, ('i', 4))

    def run(self):
        h_process = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, self.pid)
        if not h_process:
            self.progress.emit("Error: Could not open process (Run as Admin).")
            self.finished.emit([])
            return

        fmt, size = self.get_type_format()
        results = []

        if self.scan_type == 'exact' and not self.previous_results:
            # First Scan: Enumerate Memory Regions
            address = 0
            mbi = MEMORY_BASIC_INFORMATION()
            target_val = float(self.scan_value) if self.data_type != 'int' else int(self.scan_value)

            while kernel32.VirtualQueryEx(h_process, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                # Scan committed, readable/writeable memory only
                if mbi.State == MEM_COMMIT and (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)):
                    buffer = ctypes.create_string_buffer(mbi.RegionSize)
                    bytes_read = ctypes.c_size_t()
                    
                    if kernel32.ReadProcessMemory(h_process, mbi.BaseAddress, buffer, mbi.RegionSize, ctypes.byref(bytes_read)):
                        raw_data = buffer.raw[:bytes_read.value]
                        for i in range(0, len(raw_data) - size + 1, size):
                            try:
                                val = struct.unpack(fmt, raw_data[i:i+size])[0]
                                if abs(val - target_val) < 0.0001:
                                    results.append(address + i)
                            except struct.error:
                                continue

                address += mbi.RegionSize
                if address >= 0x7FFFFFFF0000:  # User-mode memory cap
                    break

        else:
            # Next Scan: Filter Existing Address List
            for addr in self.previous_results:
                buffer = ctypes.create_string_buffer(size)
                bytes_read = ctypes.c_size_t()
                if kernel32.ReadProcessMemory(h_process, ctypes.c_void_p(addr), buffer, size, ctypes.byref(bytes_read)):
                    try:
                        current_val = struct.unpack(fmt, buffer.raw)[0]
                        if self.scan_type == 'exact':
                            target_val = float(self.scan_value) if self.data_type != 'int' else int(self.scan_value)
                            if abs(current_val - target_val) < 0.0001:
                                results.append(addr)
                    except struct.error:
                        continue

        kernel32.CloseHandle(h_process)
        self.progress.emit(f"Scan complete. Found {len(results)} matches.")
        self.finished.emit(results)


# --- Main GUI Application ---
class MemoryScannerGUI(QMainWindow):
    def __init__(self):
        super().__init__()
        app.setWindowIcon(QIcon("icon.ico"))

        window = QMainWindow()
        window.setWindowTitle("My Cheat Engine")

        window.setWindowIcon(QIcon("icon.ico"))
        
        self.current_results = []
        self.frozen_addresses = {} # {address: (type, target_value)}

        self.init_ui()
        
        # Setup Freeze Timer (100 ms interval)
        self.freeze_timer = QTimer()
        self.freeze_timer.timeout.connect(self.process_freezes)
        self.freeze_timer.start(100)

    def init_ui(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)

        # --- Top Section: Process Selection ---
        proc_layout = QHBoxLayout()
        proc_layout.addWidget(QLabel("Target PID:"))
        self.pid_input = QLineEdit()
        self.pid_input.setPlaceholderText("Enter Process ID")
        proc_layout.addWidget(self.pid_input)
        
        self.type_combo = QComboBox()
        self.type_combo.addItems(["int", "float", "double"])
        proc_layout.addWidget(QLabel("Data Type:"))
        proc_layout.addWidget(self.type_combo)
        
        main_layout.addLayout(proc_layout)

        # --- Middle Section: Scanning Panel & Results ---
        scan_box = QGroupBox("Memory Scanner")
        scan_layout = QHBoxLayout(scan_box)

        # Left Panel Controls
        ctrl_layout = QVBoxLayout()
        self.value_input = QLineEdit()
        self.value_input.setPlaceholderText("Scan Value")
        ctrl_layout.addWidget(self.value_input)

        self.btn_first_scan = QPushButton("Initial Scan")
        self.btn_first_scan.clicked.connect(self.start_initial_scan)
        ctrl_layout.addWidget(self.btn_first_scan)

        self.btn_next_scan = QPushButton("Next Scan (Exact)")
        self.btn_next_scan.clicked.connect(self.start_next_scan)
        ctrl_layout.addWidget(self.btn_next_scan)

        self.status_label = QLabel("Status: Idle")
        ctrl_layout.addWidget(self.status_label)
        ctrl_layout.addStretch()

        # Right Panel Table (Scan Results)
        self.results_table = QTableWidget(0, 2)
        self.results_table.setHorizontalHeaderLabels(["Address", "Value"])
        self.results_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.results_table.doubleClicked.connect(self.add_to_watchlist)

        scan_layout.addLayout(ctrl_layout, 1)
        scan_layout.addWidget(self.results_table, 2)
        main_layout.addWidget(scan_box)

        # --- Bottom Section: Address Watchlist & Freeze ---
        watchlist_box = QGroupBox("Address Watchlist (Double click results above to add)")
        watch_layout = QVBoxLayout(watchlist_box)

        self.watchlist_table = QTableWidget(0, 4)
        self.watchlist_table.setHorizontalHeaderLabels(["Freeze", "Address", "Type", "Value"])
        self.watchlist_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.watchlist_table.cellChanged.connect(self.on_watchlist_changed)

        watch_layout.addWidget(self.watchlist_table)
        main_layout.addWidget(watchlist_box)

        # --- Extra Features: Pointer Scanner Tab Placeholder ---
        tabs = QTabWidget()
        ptr_tab = QWidget()
        ptr_layout = QVBoxLayout(ptr_tab)
        ptr_layout.addWidget(QLabel("Pointer Scan Configuration:"))
        ptr_layout.addWidget(QLineEdit(placeholderText="Base Address Offset (e.g. 0x10)"))
        ptr_layout.addWidget(QLineEdit(placeholderText="Max Offset Depth"))
        ptr_layout.addWidget(QPushButton("Execute Pointer Map Search"))
        tabs.addTab(ptr_tab, "Pointer Scanner")
        main_layout.addWidget(tabs)

    # --- Scanning Actions ---
    def start_initial_scan(self):
        pid = self.parse_pid()
        if not pid: return
        
        self.status_label.setText("Scanning memory regions...")
        self.worker = ScanWorker(
            pid, self.type_combo.currentText(), 
            self.value_input.text(), 'exact'
        )
        self.worker.progress.connect(self.status_label.setText)
        self.worker.finished.connect(self.display_scan_results)
        self.worker.start()

    def start_next_scan(self):
        pid = self.parse_pid()
        if not pid or not self.current_results: return

        self.status_label.setText("Filtering results...")
        self.worker = ScanWorker(
            pid, self.type_combo.currentText(), 
            self.value_input.text(), 'exact', 
            previous_results=self.current_results
        )
        self.worker.progress.connect(self.status_label.setText)
        self.worker.finished.connect(self.display_scan_results)
        self.worker.start()

    def display_scan_results(self, results):
        self.current_results = results
        self.results_table.setRowCount(0)
        
        # Display up to first 1000 results for performance
        for addr in results[:1000]:
            row = self.results_table.rowCount()
            self.results_table.insertRow(row)
            self.results_table.setItem(row, 0, QTableWidgetItem(hex(addr)))
            self.results_table.setItem(row, 1, QTableWidgetItem(self.value_input.text()))

    # --- Watchlist & Freeze Logic ---
    def add_to_watchlist(self, index):
        row = index.row()
        addr_str = self.results_table.item(row, 0).text()
        val_str = self.results_table.item(row, 1).text()
        data_type = self.type_combo.currentText()

        w_row = self.watchlist_table.rowCount()
        self.watchlist_table.insertRow(w_row)

        chk = QCheckBox()
        self.watchlist_table.setCellWidget(w_row, 0, chk)
        self.watchlist_table.setItem(w_row, 1, QTableWidgetItem(addr_str))
        self.watchlist_table.setItem(w_row, 2, QTableWidgetItem(data_type))
        self.watchlist_table.setItem(w_row, 3, QTableWidgetItem(val_str))

    def on_watchlist_changed(self, row, col):
        if col == 3:  # Value modified in watchlist
            addr_str = self.watchlist_table.item(row, 1).text()
            data_type = self.watchlist_table.item(row, 2).text()
            new_val = self.watchlist_table.item(row, 3).text()
            self.write_memory(int(addr_str, 16), data_type, new_val)

    def process_freezes(self):
        pid = self.parse_pid(show_error=False)
        if not pid: return

        for row in range(self.watchlist_table.rowCount()):
            chk = self.watchlist_table.cellWidget(row, 0)
            if chk and chk.isChecked():
                addr_str = self.watchlist_table.item(row, 1).text()
                data_type = self.watchlist_table.item(row, 2).text()
                val_str = self.watchlist_table.item(row, 3).text()
                
                try:
                    self.write_memory(int(addr_str, 16), data_type, val_str)
                except Exception:
                    pass

    def write_memory(self, address, data_type, value):
        pid = self.parse_pid()
        if not pid: return

        h_process = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
        if not h_process: return

        fmt_map = {'int': ('i', 4, int), 'float': ('f', 4, float), 'double': ('d', 8, float)}
        fmt, size, cast = fmt_map[data_type]
        
        try:
            packed_val = struct.pack(fmt, cast(value))
            bytes_written = ctypes.c_size_t()
            kernel32.WriteProcessMemory(h_process, ctypes.c_void_p(address), packed_val, size, ctypes.byref(bytes_written))
        finally:
            kernel32.CloseHandle(h_process)

    def parse_pid(self, show_error=True):
        try:
            return int(self.pid_input.text())
        except ValueError:
            if show_error:
                QMessageBox.warning(self, "Invalid PID", "Please enter a valid integer PID.")
            return None

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MemoryScannerGUI()
    window.show()
    sys.exit(app.exec())