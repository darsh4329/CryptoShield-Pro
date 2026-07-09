import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import Canvas

# Custom Color definitions matching ttkbootstrap Cyborg / Dark themes for custom drawings (e.g. Canvas charts)
COLOR_BG_DARK = "#06090F"
COLOR_BG_CARD = "#0C1017"
COLOR_CYBER_BLUE = "#00B4D8"
COLOR_CYBER_GREEN = "#06D6A0"
COLOR_CYBER_RED = "#EF476F"
COLOR_TEXT_MUTED = "#8B949E"

class StatsCard(tb.Frame):
    """
    A custom styled card widget for displaying statistics.
    Includes a title, a large value display, and a cyber-themed accent line.
    """
    def __init__(self, parent, title: str, value: str, icon_symbol: str = "🔑", bootstyle="dark", accent_color=COLOR_CYBER_BLUE):
        super().__init__(parent, padding=12, bootstyle=bootstyle)
        
        # Draw a custom canvas-based side accent line to look extremely premium
        self.accent_canvas = Canvas(self, width=4, height=60, bg=COLOR_BG_CARD, highlightthickness=0)
        self.accent_canvas.pack(side=LEFT, fill=Y, padx=(0, 10))
        self.accent_canvas.create_rectangle(0, 0, 4, 60, fill=accent_color, outline="")
        
        # Label container
        info_frame = tb.Frame(self, bootstyle=bootstyle)
        info_frame.pack(side=LEFT, fill=BOTH, expand=True)
        
        # Title Label
        title_lbl = tb.Label(
            info_frame, 
            text=f"{icon_symbol} {title.upper()}", 
            font=("Helvetica", 9, "bold"), 
            foreground=COLOR_TEXT_MUTED,
            bootstyle=bootstyle
        )
        title_lbl.pack(anchor=W, pady=(0, 2))
        
        # Value Label
        self.value_lbl = tb.Label(
            info_frame, 
            text=value, 
            font=("Helvetica", 18, "bold"), 
            bootstyle=bootstyle
        )
        self.value_lbl.pack(anchor=W)
        
    def update_value(self, new_value: str):
        """Helper to dynamically refresh card values."""
        self.value_lbl.config(text=new_value)
