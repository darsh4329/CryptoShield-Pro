#!/usr/bin/env python3
"""
CryptoShield Pro - Entry Point
Launches the ttkbootstrap modern GUI security toolkit.
"""
import sys
from cryptoshield.gui.app import CryptoShieldApp
from cryptoshield.logger import log_event

def main():
    app = CryptoShieldApp()
    app.mainloop()

if __name__ == "__main__":
    main()
