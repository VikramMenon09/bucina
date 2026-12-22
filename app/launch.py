"""Entry point of the installed command. server.py and its neighbours import each other by plain name."""
import os
import sys


def main():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import server
    server.main()
