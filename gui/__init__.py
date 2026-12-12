"""FileSecure graphical user interface (presentation layer).

Package layout:

    theme.py            colours, fonts and display labels
    components.py       reusable widgets, formatting helpers, Page base class
    app.py              FileSecureGUI: main window, sessions, threading, errors
    auth_screens.py     first-run setup, login, registration
    shell.py            sidebar layout and page navigation after login
    dashboard.py        dashboard page
    files.py            file list and upload pages
    audit_viewer.py     audit log viewer
    user_management.py  user administration page

The GUI makes no security decisions. Every action is sent with the session
token to ``app_context.FileSecureApp``, whose services validate the session,
enforce RBAC and write audit records.
"""

from gui.app import FileSecureGUI

__all__ = ["FileSecureGUI"]
