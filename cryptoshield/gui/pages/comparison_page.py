import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import messagebox
from threading import Thread

from cryptoshield.crypto.benchmark import CryptoBenchmark
from cryptoshield.gui.styles import COLOR_CYBER_BLUE, COLOR_CYBER_GREEN, COLOR_CYBER_RED, COLOR_TEXT_MUTED

class ComparisonPage(tb.Frame):
    """
    Comparison view featuring educational matrices comparing cryptographic algorithms,
    and a custom live benchmarking Canvas bar chart.
    """
    def __init__(self, parent, controller):
        super().__init__(parent, padding=10)
        self.controller = controller
        
        self.columnconfigure(0, weight=1)
        
        self.setup_educational_grid()
        self.setup_benchmark_section()
        
    def setup_educational_grid(self):
        """Builds static comparison table for AES, RSA, SHA-256, SHA-512."""
        edu_frame = tb.LabelFrame(self, text="📚 ALGORITHM COMPARISON REFERENCE", padding=12)
        edu_frame.pack(fill=X, side=TOP, pady=(0, 15))
        
        # Grid headers
        headers = ["Algorithm", "Type / Purpose", "Key / Output Size", "Security Strength", "Primary Use Case"]
        for idx, h in enumerate(headers):
            tb.Label(edu_frame, text=h, font=("Helvetica", 9, "bold"), foreground=COLOR_CYBER_BLUE).grid(row=0, column=idx, padx=10, pady=5, sticky=W)
            
        # Grid rows data
        comparison_data = [
            ("AES-256", "Symmetric Cipher", "256 bits", "Very High (Quantum Safe)", "Bulk file & database encryption"),
            ("RSA-3072", "Asymmetric Cipher", "3072 bits", "High (NIST Standard)", "Key exchange & envelopes"),
            ("SHA-256", "Hash Function", "256 bits output", "Cryptographically Secure", "Integrity check, blockchain, KDF"),
            ("SHA-512", "Hash Function", "512 bits output", "Cryptographically Secure", "Large file hashing & signatures")
        ]
        
        for r_idx, row in enumerate(comparison_data, start=1):
            for c_idx, val in enumerate(row):
                lbl = tb.Label(edu_frame, text=val, font=("Helvetica", 9))
                lbl.grid(row=r_idx, column=c_idx, padx=10, pady=5, sticky=W)
                
        # Configure columns stretch
        for i in range(5):
            edu_frame.columnconfigure(i, weight=1)

    def setup_benchmark_section(self):
        """Sets up the benchmark activation controls and interactive canvas drawings."""
        bench_frame = tb.LabelFrame(self, text="📉 LIVE CRYPTOGRAPHIC SPEED PERFORMANCE BENCHMARK", padding=12)
        bench_frame.pack(fill=BOTH, expand=True, side=TOP)
        
        ctrl_frame = tb.Frame(bench_frame)
        ctrl_frame.pack(fill=X, pady=(0, 10))
        
        self.bench_btn = tb.Button(
            ctrl_frame, 
            text="⚡ Run System Performance Benchmark", 
            bootstyle="primary", 
            command=self.trigger_benchmarks_thread
        )
        self.bench_btn.pack(side=LEFT)
        
        self.bench_status_lbl = tb.Label(
            ctrl_frame, 
            text="Benchmarking will execute on live buffers.", 
            font=("Helvetica", 9, "italic"),
            foreground=COLOR_TEXT_MUTED
        )
        self.bench_status_lbl.pack(side=LEFT, padx=15, pady=5)
        
        # Grid columns for canvas charts
        chart_grid = tb.Frame(bench_frame)
        chart_grid.pack(fill=BOTH, expand=True)
        chart_grid.columnconfigure(0, weight=1)
        chart_grid.columnconfigure(1, weight=1)
        chart_grid.rowconfigure(0, weight=1)
        
        # 1. Symmetric/Hash Canvas Chart (MB/s)
        sym_container = tb.Frame(chart_grid)
        sym_container.grid(row=0, column=0, padx=(0, 10), sticky=NSEW)
        tb.Label(sym_container, text="Symmetric Encryption & Hashing Speed (MB/second)", font=("Helvetica", 9, "bold")).pack(anchor=W)
        
        self.canvas_sym = tk.Canvas(sym_container, height=220, bg="#0C1017", highlightthickness=1, highlightbackground="#1B263B")
        self.canvas_sym.pack(fill=BOTH, expand=True, pady=5)
        
        # 2. Asymmetric Canvas Chart (Ops/Sec)
        asym_container = tb.Frame(chart_grid)
        asym_container.grid(row=0, column=1, sticky=NSEW)
        tb.Label(asym_container, text="Asymmetric Cryptography Rates (Ops/second)", font=("Helvetica", 9, "bold")).pack(anchor=W)
        
        self.canvas_asym = tk.Canvas(asym_container, height=220, bg="#0C1017", highlightthickness=1, highlightbackground="#1B263B")
        self.canvas_asym.pack(fill=BOTH, expand=True, pady=5)
        
        # Draw placeholder states
        self.draw_placeholder_chart(self.canvas_sym, "Run benchmark to show data")
        self.draw_placeholder_chart(self.canvas_asym, "Run benchmark to show data")

    def draw_placeholder_chart(self, canvas: tk.Canvas, text: str):
        canvas.delete("all")
        canvas.create_text(180, 110, text=text, fill=COLOR_TEXT_MUTED, font=("Helvetica", 10, "italic"))

    def trigger_benchmarks_thread(self):
        """Runs benchmarks on a background thread so Tkinter UI doesn't lock/freeze."""
        self.bench_btn.config(state=DISABLED)
        self.bench_status_lbl.config(text="Benchmarking in progress (performing crypto loops)...")
        self.controller.set_status("Running cryptographic benchmarks...", is_busy=True)
        
        # Clear charts
        self.draw_placeholder_chart(self.canvas_sym, "Benchmarking running...")
        self.draw_placeholder_chart(self.canvas_asym, "Benchmarking running...")
        
        thread = Thread(target=self.run_benchmarks_worker, daemon=True)
        thread.start()

    def run_benchmarks_worker(self):
        try:
            results = CryptoBenchmark.run_all()
            # Queue UI rendering on main thread
            self.after(0, lambda: self.render_benchmark_charts(results))
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Benchmark Failed", f"An error occurred: {str(e)}"))
            self.after(0, lambda: self.reset_bench_buttons())

    def render_benchmark_charts(self, results):
        """Draws professional, dark-themed charts dynamically inside the Tkinter Canvas widgets."""
        self.bench_status_lbl.config(text=f"Benchmark finished in {results['total_benchmark_time_sec']:.2f} seconds.")
        self.controller.set_status("Benchmarks complete.")
        self.bench_btn.config(state=NORMAL)
        
        # Render Symmetric & Hashing Chart (Throughput MB/s)
        self.canvas_sym.delete("all")
        sym_data = [
            ("AES-128 Enc", results["aes"].get("AES-128_encrypt", 0.0), COLOR_CYBER_BLUE),
            ("AES-256 Enc", results["aes"].get("AES-256_encrypt", 0.0), "#0077B6"),
            ("SHA-256", results["sha"].get("SHA-256", 0.0), COLOR_CYBER_GREEN),
            ("SHA-512", results["sha"].get("SHA-512", 0.0), "#52B788")
        ]
        self.draw_bars(self.canvas_sym, sym_data, "MB/s")
        
        # Render Asymmetric Chart (Rates Ops/sec)
        self.canvas_asym.delete("all")
        asym_data = [
            ("RSA Sign", results["rsa"].get("RSA-2048_sign_ops_sec", 0.0), COLOR_CYBER_RED),
            ("RSA Verify", results["rsa"].get("RSA-2048_verify_ops_sec", 0.0), "#FFB703")
        ]
        self.draw_bars(self.canvas_asym, asym_data, "Ops/s")

    def draw_bars(self, canvas: tk.Canvas, data, unit: str):
        """Draws styled bar layouts with markers and legends inside canvas."""
        canvas.update()
        w = canvas.winfo_width()
        h = canvas.winfo_height()
        
        padding_x = 40
        padding_y = 30
        
        graph_w = w - (padding_x * 2)
        graph_h = h - (padding_y * 2)
        
        # Find max value to scale chart
        vals = [val for _, val, _ in data]
        max_val = max(vals) if vals else 1.0
        # Rounded max value for round axis markers
        scale_max = max_val * 1.1 if max_val > 0 else 1.0
        
        # Draw background grids
        grid_lines = 4
        for idx in range(grid_lines + 1):
            y_pos = padding_y + (graph_h * (1 - idx / grid_lines))
            canvas.create_line(padding_x, y_pos, w - padding_x, y_pos, fill="#1B263B", dash=(2, 2))
            
            # Value tag
            grid_val = (scale_max / grid_lines) * idx
            canvas.create_text(padding_x - 8, y_pos, text=f"{grid_val:.0f}", fill=COLOR_TEXT_MUTED, font=("Helvetica", 7), anchor=E)
            
        # Draw bars
        bar_count = len(data)
        bar_gap = 15
        total_gaps_w = bar_gap * (bar_count + 1)
        bar_w = (graph_w - total_gaps_w) / bar_count
        
        for idx, (label, val, color) in enumerate(data):
            x0 = padding_x + bar_gap + (idx * (bar_w + bar_gap))
            x1 = x0 + bar_w
            
            # Scaled height
            val_h = (val / scale_max) * graph_h
            y0 = h - padding_y - val_h
            y1 = h - padding_y
            
            # Draw bar rectangle
            canvas.create_rectangle(x0, y0, x1, y1, fill=color, outline="")
            
            # Draw label
            canvas.create_text((x0 + x1) / 2, y1 + 10, text=label, fill="#E2E8F0", font=("Helvetica", 7, "bold"), anchor=N)
            
            # Draw value text above bar
            canvas.create_text((x0 + x1) / 2, y0 - 8, text=f"{val:.1f} {unit}", fill=COLOR_CYBER_BLUE, font=("Helvetica", 7, "bold"))

    def reset_bench_buttons(self):
        self.bench_btn.config(state=NORMAL)
        self.bench_status_lbl.config(text="Benchmark failed.")

    def refresh(self):
        """Standard refresh hook."""
        pass
